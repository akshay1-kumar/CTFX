"""Read-only inspection of programs and keys: radare2 (rabin2) and OpenSSL."""

from __future__ import annotations

import json
import re
from typing import Any

from ctfx.tool_manager.adapters.base import Operation
from ctfx.tool_manager.adapters.forensics import _limited

_PROGRAMS = frozenset({"elf", "pe", "macho", "dos", "java-class"})
_PEM = frozenset({"pem"})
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


OPERATIONS = (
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
