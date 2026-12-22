"""Small synthetic files. Built by hand, so the tests need no third-party samples."""

import gzip
import io
import struct
import tarfile
import zipfile
import zlib


def elf(imports=(), nx=True, kind=2, interp=True, extra=b"", order="<"):
    segments = [(0x6474E551, 6 if nx else 7), (2, 6)] + ([(3, 4)] if interp else [])
    ident = b"\x7fELF\x02" + (b"\x01" if order == "<" else b"\x02") + b"\x01" + bytes(9)
    header = ident + struct.pack(
        order + "HHIQQQIHHHHHH", kind, 62, 1, 0, 64, 0, 0, 64, 56, len(segments), 64, 0, 0
    )
    table = b"".join(struct.pack(order + "IIQQQQQQ", t, f, 0, 0, 0, 0, 0, 0) for t, f in segments)
    return header + table + b"\0" + b"\0".join(n.encode() for n in imports) + b"\0" + extra


def pe(dotnet=False):
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    struct.pack_into("<H", data, 132, 0x8664)
    struct.pack_into("<HH", data, 128 + 22, 0x2022, 0x20B)
    struct.pack_into("<I", data, 128 + 24 + 112 + 14 * 8, 0x2000 if dotnet else 0)
    return bytes(data)


def png(trailing=b""):
    def chunk(name, body):
        return (
            struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"\0\0"))
        + chunk(b"IEND", b"")
        + trailing
    )


def pcap(packets=3, link=1):
    body = b"".join(struct.pack("<IIII", 0, 0, 4, 4) + b"abcd" for _ in range(packets))
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link) + body


def zipped(files, encrypted=False):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    data = bytearray(buffer.getvalue())
    if encrypted:  # zipfile cannot encrypt, so set the flag in both headers
        for magic, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            at = data.find(magic)
            while at >= 0:
                data[at + offset] |= 1
                at = data.find(magic, at + 1)
    return bytes(data)


def tarred(files, links=(), compress=False):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name, destination in links:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, destination
            archive.addfile(info)
    return gzip.compress(buffer.getvalue()) if compress else buffer.getvalue()
