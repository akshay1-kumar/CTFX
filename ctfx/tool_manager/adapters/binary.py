"""Read-only inspection of programs and keys: radare2 (rabin2), OpenSSL, ROPgadget, one_gadget."""

from __future__ import annotations

import json
import re
from typing import Any

from ctfx.tool_manager.adapters.base import Operation
from ctfx.tool_manager.adapters.forensics import _limited

_PROGRAMS = frozenset({"elf", "pe", "macho", "dos", "java-class"})
_NATIVE = frozenset({"elf", "pe", "macho"})  # formats with machine-code gadgets
_LIBC = frozenset({"elf"})
_PEM = frozenset({"pem"})
# High-value gadgets for a ROP chain, reported separately from the full list.
_KEY_GADGETS = (
    "pop rdi ; ret", "pop rsi ; ret", "pop rdx ; ret", "pop rcx ; ret", "pop rax ; ret",
    "pop rbp ; ret", "pop rsp ; ret", "leave ; ret", "syscall", "syscall ; ret", "int 0x80", "ret",
)  # fmt: skip
_KEPT = ("arch", "bits", "bintype", "class", "compiler", "lang", "machine", "os", "canary", "nx",
         "pic", "relro", "static", "stripped", "signed", "compiled")  # fmt: skip


def parse_rabin2(text: str) -> dict[str, Any]:
    data = json.loads(text)
    info = data["info"]
    if not info.get("bintype"):
        raise ValueError("not a program")
    imports = [
        {"name": str(item.get("name", "")), "library": item.get("libname")}
        for item in data.get("imports", [])
    ]
    return {"info": {k: info[k] for k in _KEPT if k in info}, **_limited("imports", imports)}


def _number(text: str, name: str) -> int | None:
    match = re.search(rf"^\s*{name}:\s*\n((?:\s+(?:[0-9a-f]{{2}}:?)+\s*\n)+)", text, re.M | re.I)
    return int(re.sub(r"[\s:]", "", match[1]), 16) if match else None


def parse_key(text: str) -> dict[str, Any]:
    """Public values only: the private ones stay in the output file of the run."""
    bits = re.search(r"(Private|Public)-Key: \((\d+) bit", text)
    if not bits:
        raise ValueError("no key")
    modulus = _number(text, "modulus")
    exponent = re.search(r"^\s*(?:public)?exponent: (\d+)", text, re.M | re.I)
    curve = re.search(r"ASN1 OID: (\S+)", text)
    subject = re.search(r"^\s*Subject: (.+)$", text, re.M)
    issuer = re.search(r"^\s*Issuer: (.+)$", text, re.M)
    return {
        "bits": int(bits[2]),
        "kind": "rsa" if modulus else "ec" if curve else "other",
        # As text, since JSON readers often round large numbers.
        "modulus": str(modulus) if modulus else None,
        "exponent": exponent[1] if exponent else None,
        "curve": curve[1] if curve else None,
        "subject": subject[1].strip() if subject else None,
        "issuer": issuer[1].strip() if issuer else None,
    }


def parse_ropgadget(text: str) -> dict[str, Any]:
    """Gadgets ROPgadget printed, with the useful ones pulled out by their address."""
    total = re.search(r"Unique gadgets found:\s*(\d+)", text)
    rows = []
    for line in text.splitlines():
        hit = re.match(r"(0x[0-9A-Fa-f]+) : (\S.*)$", line)
        if hit:
            rows.append({"address": int(hit[1], 16), "gadget": hit[2].strip()[:200]})
    if total is None and not rows:
        raise ValueError("no gadgets")
    first: dict[str, int] = {}
    for row in rows:
        first.setdefault(str(row["gadget"]), int(row["address"]))
    useful = {gadget: first[gadget] for gadget in _KEY_GADGETS if gadget in first}
    count = int(total[1]) if total else len(rows)
    return {"total": count, "useful": useful, **_limited("gadgets", rows)}


def parse_one_gadget(text: str) -> dict[str, Any]:
    """Each libc one-shot gadget: its offset, the call it makes and the constraints to meet."""
    rows = []
    for block in re.split(r"\n\s*\n", text.strip()):
        head = re.match(r"(0x[0-9A-Fa-f]+)\s+(\S.*)", block)
        if not head:
            continue
        constraints = [
            line.strip()[:200]
            for line in block.splitlines()[1:]
            if line.strip() and line.strip() != "constraints:"
        ]
        rows.append(
            {
                "offset": int(head[1], 16),
                "command": head[2].strip()[:200],
                "constraints": constraints[:20],
            }
        )
    if not rows:
        raise ValueError("no one-gadgets")
    return _limited("gadgets", rows)


OPERATIONS = (
    # Listing gadgets only reads the file; it never runs the program.
    Operation("ropgadget", "gadgets", "ROP gadgets for building a chain", "local_analysis",
              ("--binary",), parse_ropgadget, _NATIVE),
    Operation("one_gadget", "magic", "libc one-shot execve gadgets", "local_analysis",
              (), parse_one_gadget, _LIBC),
    Operation("radare2", "info", "Format, protections and imports (rabin2)", "local_analysis",
              ("-j", "-I", "-i"), parse_rabin2, _PROGRAMS, program="rabin2"),
    Operation("openssl", "public-key", "Read a public key", "local_analysis",
              ("pkey", "-pubin", "-noout", "-text", "-in"), parse_key, _PEM),
    # The empty password keeps OpenSSL from asking for one.
    Operation("openssl", "private-key", "Read a private key without a password", "local_analysis",
              ("pkey", "-passin", "pass:", "-noout", "-text", "-in"), parse_key, _PEM),
    Operation("openssl", "certificate", "Read a certificate", "local_analysis",
              ("x509", "-noout", "-text", "-in"), parse_key, _PEM),
)  # fmt: skip
