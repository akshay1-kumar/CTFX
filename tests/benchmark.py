"""Make a synthetic benchmark with known flags: python tests/benchmark.py NEW_FOLDER

The cases were written by the people who wrote the rules, so good results here show that
CTFX does what it is meant to do, not how well it does on challenges it has never seen.
"""

import base64
import codecs
import io
import random
import subprocess
import sys
import zipfile
from pathlib import Path

import yaml
from PIL import Image
from PIL.PngImagePlugin import PngInfo

PDF = (
    b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
    b"2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
)


def png(comment: str = "", bits: bytes = b"") -> bytes:
    values = [byte >> (7 - i) & 1 for byte in bits for i in range(8)]
    values += [0] * (64 * 64 * 3 - len(values))
    image = Image.new("RGB", (64, 64))
    image.putdata([tuple(120 | v for v in values[i : i + 3]) for i in range(0, len(values), 3)])
    info = PngInfo()
    if comment:
        info.add_text("Comment", comment, zip=True)  # compressed, so not visible in the bytes
    buffer = io.BytesIO()
    image.save(buffer, "PNG", pnginfo=info)
    return buffer.getvalue()


def elf(folder: Path, text: str) -> bytes:
    (folder / "p.c").write_text(
        f'#include <stdio.h>\nint main(void) {{ return puts("{text}"); }}\n'
    )
    subprocess.run(["gcc", "-o", folder / "p", folder / "p.c"], check=True)
    return (folder / "p").read_bytes()


def zipped(name: str, data: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return buffer.getvalue()


def main(root: Path) -> None:
    root.mkdir()
    work = root / "work"
    work.mkdir()
    noise = random.Random(5).randbytes  # noqa: S311 - reproducible filler
    prose = b"Please read the handbook before you use the machine. The key is on the shelf.\n"
    image = ["file", "exiftool", "binwalk", "zsteg"]
    f = "HICAS{{{}}}".format
    # name, content, category, flags, tools
    cases = [
        ("base64.txt", base64.b64encode(f("b64_0ne").encode()), "crypto", [f("b64_0ne")], []),
        ("layers.txt", base64.b64encode(base64.b32encode(f("l4yers").encode()).hex().encode()),
         "crypto", [f("l4yers")], []),
        ("xor.hex", bytes(c ^ 0x33 for c in f("x0red").encode()).hex().encode(), "crypto",
         [f("x0red")], []),
        ("rot.txt", codecs.encode(prose.decode() + "It is " + f("r0tated"), "rot13").encode(),
         "crypto", [f("r0tated")], []),
        ("comment.png", png(comment=f("metad4ta")), "steganography", [f("metad4ta")], image),
        ("lsb.png", png(bits=(f("lsb_b1ts") + " ").encode() * 6), "steganography",
         [f("lsb_b1ts")], image),
        ("clean.png", png(), "steganography", [], image),
        ("program", elf(work, f("str1ngs")), "reverse", [f("str1ngs")], ["file", "readelf", "strings"]),
        ("doc.pdf", PDF, "forensics", [], ["file", "exiftool", "pdfid", "pdf-parser"]),
        ("access.log", b'1.2.3.4 - - [1/Jan/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "-"\n' * 40,
         "forensics", [], []),
        ("nested.zip", zipped("in/a.zip", zipped("n.txt", f("n3sted").encode())), "misc",
         [f("n3sted")], []),
        ("wide.bin", noise(3000) + f("w1de").encode("utf-16-le") + noise(3000), "misc", [f("w1de")],
         ["file", "strings", "binwalk"]),
        ("noise.bin", noise(200_000), "misc", [], ["file", "strings", "binwalk"]),
        # Text that looks like a flag but is not one.
        ("template.txt", prose + b"Send it as HICAS{your_flag_here} or HICAS{...}\n", "misc", [], []),
        ("style.txt", b"flag{ color: red; } CTF{ return x; }\n" + prose, "misc", [], []),
        ("app.py", b"from flask import Flask\napp = Flask(__name__)\n@app.route('/')\ndef i(): return ''\n",
         "web", [], []),
    ]  # fmt: skip
    rows = []
    for name, data, category, flags, tools in cases:
        (root / name).write_bytes(data)
        rows.append(
            {"id": name, "path": name, "category": category, "flags": flags, "tools": tools}
        )
    manifest = {"name": "synthetic", "origin": "made by tests/benchmark.py", "cases": rows}
    (root / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
