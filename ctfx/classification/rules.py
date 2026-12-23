"""What each observation says about the category. File names are never used."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from ctfx.classification.engine import Signal
from ctfx.detection.encodings import looks_encoded, looks_shifted

_IMAGE = ("exiftool", "binwalk", "zsteg", "steghide")
_ELF = ("checksec", "ghidra", "radare2", "strings")
_DISK = ("sleuthkit", "autopsy", "binwalk")
_MEMORY = ("volatility3", "strings", "yara")

# Variants of one thing are one piece of evidence, however many are present.
_FAMILIES = {
    **dict.fromkeys(("png", "jpeg", "gif", "bmp", "tiff", "webp"), "image"),
    **dict.fromkeys(("pcap", "pcapng"), "capture"),
    **dict.fromkeys(("wav", "audio"), "audio"),
    **dict.fromkeys(("ole", "ooxml", "rtf", "pdf"), "document"),
    **dict.fromkeys(("elf", "pe", "dos", "macho"), "executable"),
}

# file type -> (category, weight, tools)
_BY_TYPE: dict[str, tuple[tuple[str, float, tuple[str, ...]], ...]] = {
    "elf": (("reverse", 0.55, _ELF), ("pwn", 0.25, ("checksec", "gdb"))),
    "pe": (("reverse", 0.75, ("ghidra", "strings")),),
    "dos": (("reverse", 0.6, ("ghidra", "strings")),),
    "macho": (("reverse", 0.75, ("ghidra", "strings")),),
    "java-class": (("reverse", 0.75, ("jadx",)),),
    "jar": (("reverse", 0.7, ("jadx",)),),
    "pyc": (("reverse", 0.75, ("strings",)),),
    "wasm": (("reverse", 0.65, ("ghidra",)), ("web", 0.2, ())),
    "apk": (("mobile", 0.95, ("jadx", "apktool", "mobsf")), ("reverse", 0.35, ("jadx",))),
    "dex": (("mobile", 0.8, ("jadx",)), ("reverse", 0.4, ("jadx",))),
    "pcap": (("network", 0.9, ("tshark", "wireshark", "zeek")), ("forensics", 0.3, ())),
    "pcapng": (("network", 0.9, ("tshark", "wireshark", "zeek")), ("forensics", 0.3, ())),
    "pdf": (("forensics", 0.5, ("pdfid", "pdf-parser", "exiftool")),),
    "ole": (("forensics", 0.55, ("oletools", "exiftool")),),
    "ooxml": (("forensics", 0.5, ("oletools", "exiftool")),),
    "rtf": (("forensics", 0.5, ("oletools",)),),
    "wav": (("steganography", 0.6, ("sonic-visualiser", "audacity", "steghide")),),
    "audio": (("steganography", 0.55, ("sonic-visualiser", "audacity", "exiftool")),),
    "video": (("steganography", 0.35, ("exiftool", "binwalk")), ("forensics", 0.3, ())),
    "memory-lime": (("forensics", 0.95, _MEMORY),),
    "memory-windows": (("forensics", 0.95, _MEMORY),),
    "memory-raw": (("forensics", 0.7, _MEMORY),),
    "minidump": (("forensics", 0.8, _MEMORY),),
    "elf-core": (("forensics", 0.6, ("gdb", "strings")), ("reverse", 0.3, ("gdb",))),
    "luks": (("forensics", 0.6, ("hashcat",)), ("crypto", 0.35, ("hashcat",))),
    "evtx": (("forensics", 0.9, ("strings",)),),
    "registry": (("forensics", 0.9, ("strings",)),),
    "lnk": (("forensics", 0.8, ("exiftool",)),),
    "sqlite": (("forensics", 0.5, ("strings",)),),
    "php": (("web", 0.65, ("burp",)),),
    "html": (("web", 0.5, ("burp",)),),
    **{
        f"disk-{name}": (("forensics", 0.85, _DISK),)
        for name in ("ewf", "qcow", "vmdk", "squashfs", "ntfs", "fat", "iso", "ext", "mbr")
    },
    **{
        name: (("steganography", 0.45, _IMAGE), ("forensics", 0.25, ("exiftool",)))
        for name in ("png", "jpeg", "gif", "bmp", "tiff", "webp")
    },
}


@dataclass(frozen=True)
class _TextRule:
    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    reason: str
    tools: tuple[str, ...] = ()


def _rule(
    name: str, category: str, weight: float, pattern: str, reason: str, *tools: str
) -> _TextRule:
    return _TextRule(name, category, weight, re.compile(pattern, re.M | re.I), reason, tools)


# Patterns run on hostile text: keep repetition bounded or unambiguous, and use [ \t]
# rather than \s after ^, so that long runs of newlines cannot cause backtracking.
_CONTENT_RULES = (
    _rule("rsa-modulus", "crypto", 0.75, r"^[ \t]*[\"']?(?:n|modulus)[\"']?\s*[=:]\s*(?:0x)?[0-9a-f]{30,}",
          "large RSA-style modulus", "rsactftool", "sympy"),
    _rule("ciphertext", "crypto", 0.5, r"^[ \t]*[\"']?(?:c|ct|enc|cipher_?text)[\"']?\s*[=:]\s*[b\"'\[]*[0-9a-z+/=]{16,}",
          "named ciphertext value", "cyberchef"),
    _rule("crypto-code", "crypto", 0.6, r"^[ \t]*(?:from|import)\s+(?:Crypto|Cryptodome|gmpy2|sage|cryptography|ecdsa)\b",
          "code using a cryptography library", "pycryptodome", "sympy"),
    _rule("pem", "crypto", 0.55, r"^-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?(?:PRIVATE|PUBLIC) KEY|PGP MESSAGE)-----",
          "key or encrypted message in PEM form", "openssl", "rsactftool"),
    _rule("crypt-hash", "crypto", 0.6, r"\$(?:1|2[abxy]|5|6|y|argon2id?|krb5\w+)\$[./A-Za-z0-9$=,+*-]{8,}",
          "salted password hash", "john", "hashcat"),
    _rule("raw-hash", "crypto", 0.45, r"^[ \t]*(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})\s*$",
          "line that looks like a raw hash", "hashid", "john", "hashcat"),
    _rule("web-app", "web", 0.6, r"^[ \t]*(?:from flask import|import flask|from django|from fastapi import)|require\(['\"]express['\"]\)",
          "web application source", "burp"),
    _rule("browser-js", "web", 0.35, r"\bdocument\.(?:getElementById|querySelector|cookie|createElement)\b|\blocalStorage\.",
          "JavaScript for a web page", "burp"),
    _rule("http-request", "web", 0.45, r"\A(?:GET|POST|PUT|DELETE|PATCH) \S+ HTTP/[12]",
          "saved HTTP request", "burp"),
    _rule("sql-build", "web", 0.35, r"(?-i:SELECT)\s[^;\n]{1,120}\s(?-i:FROM)\s[^;\n]{0,80}?(?:['\"]\s*[+.]|\{\w+\}|\$\w+)",
          "SQL built from variables", "sqlmap"),
    _rule("access-log", "forensics", 0.6, r"\"(?:GET|POST|HEAD) \S+ HTTP/[\d.]+\" \d{3} ",
          "web server access log", "strings"),
    _rule("system-log", "forensics", 0.5, r"^\w{3} [ \d]\d \d\d:\d\d:\d\d \S+ [\w./-]+(?:\[\d+\])?: ",
          "system log", "strings"),
    _rule("scan-report", "network", 0.6, r"^\d{1,5}/(?:tcp|udp)[ \t]+(?:open|closed|filtered)\b",
          "port scan report", "nmap"),
    _rule("router-config", "network", 0.6, r"^interface [A-Z][\w-]*\d[\w/.]*[ \t]*\n(?:[ \t]+[^\n]*\n){0,20}?[ \t]+(?:no )?ip address\b",
          "router or switch configuration"),
    _rule("keystream", "crypto", 0.5, r"\bkey_?stream\b|\bbytes\(\s*\w+\s*\^\s*\w+[^\n]{0,40}\bfor\b",
          "code that mixes data with a key by XOR", "cyberchef"),
    _rule("pwntools", "pwn", 0.4, r"^[ \t]*from pwn import", "script using pwntools", "pwntools"),
    _rule("unsafe-c", "pwn", 0.55, r"\b(?:gets|strcpy|strcat|sprintf)\s*\(", "C code calling unsafe functions",
          "checksec", "gdb"),
    _rule("assembly", "reverse", 0.5, r"^.*\b(?:mov|lea|xor)\s+[er][a-ds][xip]\s*,", "assembly listing", "radare2"),
    _rule("pyjail", "misc", 0.55, r"\b(?:eval|exec)\s*\(\s*(?:input\s*\(|code|cmd|user_?input)", "evaluates user input"),
    _rule("aws", "cloud", 0.6, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\barn:aws:", "AWS identifier", "scoutsuite"),
    _rule("kubernetes", "cloud", 0.65, r"^apiVersion:\s*\S+[\s\S]{0,200}^kind:\s*\w+", "Kubernetes manifest",
          "checkov", "kube-bench"),
    _rule("terraform", "cloud", 0.6, r"^(?:resource|provider)\s+\"\w+\"", "Terraform configuration", "checkov"),
    # Many challenges of every kind ship a Dockerfile, so on its own it says little.
    _rule("dockerfile", "cloud", 0.15, r"\A(?:[ \t]*(?:#.*)?\n)*FROM \S+[\s\S]*^(?:RUN|CMD|ENTRYPOINT|COPY) ",
          "Dockerfile", "trivy"),
)  # fmt: skip

_DESCRIPTION_RULES = (
    _rule("d-web", "web", 0.4, r"\b(?:website|web ?app\w*|cookies?|sql injection|sqli|xss|ssrf|ssti|csrf|jwt|login page|http headers?|web ?(?:server|site|portal|service|application)s?|robots\.txt|admin (?:panel|page|portal))\b",
          "description mentions web topics"),
    _rule("d-crypto", "crypto", 0.45, r"\b(?:rsa|aes|cipher\w*|encrypt\w*|decrypt\w*|crypto\w*|modulus|xor(?:ed)?|vigen[eè]re|caesar|base64|hash(?:es|ed)?)\b",
          "description mentions cryptography"),
    _rule("d-forensics", "forensics", 0.45, r"\b(?:forensics?|disk image|memory (?:dump|image)|deleted files?|incident|compromised|ransomware|malware|event logs?)\b",
          "description mentions forensics"),
    _rule("d-stego", "steganography", 0.5, r"\b(?:stegan\w*|stego|lsb|hidden (?:in|inside|within) (?:the |this |an? )?(?:image|picture|photo|audio|song))\b",
          "description mentions hidden data"),
    _rule("d-osint", "osint", 0.5, r"\b(?:osint|open[- ]source intelligence|geolocat\w*|social media|(?:web|internet) archive|wayback|public (?:profile|record|post)s?|where was (?:this|the) (?:photo|picture)|find (?:the )?(?:location|person))\b",
          "description mentions open-source research"),
    _rule("d-network", "network", 0.45, r"\b(?:pcap\w*|packets?|wireshark|network (?:traffic|capture)|captured traffic|dns queries)\b",
          "description mentions network traffic"),
    _rule("d-reverse", "reverse", 0.45, r"\b(?:revers(?:e|ing)|decompil\w*|disassembl\w*|crackme|keygen|license key)\b",
          "description mentions reverse engineering"),
    _rule("d-pwn", "pwn", 0.5, r"\b(?:pwn\w*|buffer overflow|format string|heap|rop chain|shellcode|ret2\w+|stack canary|get a shell)\b",
          "description mentions binary exploitation"),
    _rule("d-mobile", "mobile", 0.5, r"\b(?:android|apk|ios app|mobile app)\b", "description mentions mobile apps"),
    _rule("d-cloud", "cloud", 0.45, r"\b(?:aws|s3 bucket|azure|gcp|kubernetes|k8s|docker|container escape|iam)\b",
          "description mentions cloud or containers"),
    _rule("d-misc", "misc", 0.4, r"\b(?:jail|sandbox escape|esolang|brainfuck|restricted shell)\b",
          "description mentions a jail or puzzle"),
    _rule("d-remote", "pwn", 0.3, r"\b(?:nc|ncat|netcat)\s+(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b", "remote TCP service", "pwntools"),
    _rule("d-remote-crypto", "crypto", 0.15, r"\b(?:nc|ncat|netcat)\s+(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b", "remote TCP service"),
    _rule("d-url", "web", 0.35, r"https?://\S+", "description contains a URL"),
)  # fmt: skip

_ALIASES = {
    "web": "web", "web exploitation": "web",
    "crypto": "crypto", "cryptography": "crypto",
    "forensics": "forensics", "forensic": "forensics", "digital forensics": "forensics",
    "stego": "steganography", "steg": "steganography", "steganography": "steganography",
    "osint": "osint", "network": "network", "networking": "network",
    "reverse": "reverse", "rev": "reverse", "reversing": "reverse", "reverse engineering": "reverse",
    "pwn": "pwn", "binary exploitation": "pwn",
    "mobile": "mobile", "android": "mobile", "cloud": "cloud",
    "misc": "misc", "miscellaneous": "misc",
}  # fmt: skip
_STATED = re.compile(
    r"^[^\w\n]{0,20}category[^\w\n]{0,10}[:=][^\w\n]{0,10}([a-z][a-z ]{0,40})", re.M | re.I
)


def file_signals(kind: str, meta: dict[str, Any], name: str) -> Iterator[Signal]:
    """Signals from one file's type and metadata. ``name`` is only used as the label."""
    if meta.get("role"):
        return  # a bundled libc or loader is not the target; see correlate()
    for category, weight, tools in _BY_TYPE.get(kind, ()):
        yield Signal(
            category,
            weight,
            f"type:{_FAMILIES.get(kind, kind)}",
            f"file type is {kind}",
            name,
            tools,
        )

    def when(
        condition: Any, category: str, weight: float, rule: str, reason: str, *tools: str
    ) -> Iterator[Signal]:
        if condition:
            yield Signal(category, weight, rule, reason, name, tools)

    risky = meta.get("risky_imports", [])
    # gets has no safe use. Ordinary programs use the others too, so they say little.
    yield from when("gets" in risky, "pwn", 0.5, "gets", "uses gets", "ropgadget")
    common = [n for n in risky if n in ("strcpy", "strcat", "sprintf", "system")]
    yield from when(common, "pwn", 0.1, "unsafe-imports", f"uses {', '.join(common)}", "ropgadget")
    yield from when(
        kind == "elf" and meta.get("nx") is False and meta.get("elf_type") != "relocatable",
        "pwn", 0.35, "exec-stack", "executable stack", "checksec",
    )  # fmt: skip
    trailing = meta.get("trailing_bytes") or meta.get("appended_zip")
    yield from when(
        trailing, "steganography", 0.5, "trailing-data", "data after the end of the file", "binwalk"
    )
    yield from when(
        trailing, "forensics", 0.3, "trailing-data", "data after the end of the file", "binwalk"
    )
    yield from when(meta.get("gps"), "osint", 0.5, "gps", "image has GPS coordinates", "exiftool")
    yield from when(meta.get("comment"), "steganography", 0.2, "comment", "image has a comment")
    yield from when(
        meta.get("macros"), "forensics", 0.4, "macros", "document has macros", "oletools"
    )
    active = meta.get("features", [])
    yield from when(
        active, "forensics", 0.3, "pdf-features", f"PDF contains {', '.join(active)}", "pdf-parser"
    )
    yield from when(
        meta.get("wireless"), "network", 0.4, "wireless", "802.11 capture", "aircrack-ng"
    )
    yield from when(
        meta.get("encrypted_members"), "crypto", 0.35, "encrypted-archive",
        "password-protected archive", "john", "hashcat",
    )  # fmt: skip
    yield from when(
        meta.get("encrypted_members"), "forensics", 0.3, "encrypted-archive",
        "password-protected archive", "john",
    )  # fmt: skip


def text_signals(text: str, kind: str, name: str) -> Iterator[Signal]:
    """Signals from the content of a text file."""
    for rule in _CONTENT_RULES:
        if rule.name == "unsafe-c" and kind != "c":
            continue
        if rule.pattern.search(text):
            yield Signal(rule.category, rule.weight, rule.name, rule.reason, name, rule.tools)
    if kind != "text":
        return
    if encoding := looks_encoded(text):
        reason = f"the whole file is one {encoding} value"
        yield Signal("crypto", 0.5, "encoded", reason, name, ("cyberchef",))
    elif looks_shifted(text):
        reason = "prose with its letters replaced"
        yield Signal("crypto", 0.6, "shifted-text", reason, name, ("cyberchef",))


def description_signals(text: str, source: str, scale: float = 1.0) -> Iterator[Signal]:
    """Signals from prose. ``scale`` weakens text that may not be the real description."""
    for rule in _DESCRIPTION_RULES:
        if match := rule.pattern.search(text):
            reason = f"{rule.reason}: {match[0][:60]!r}"
            yield Signal(rule.category, rule.weight * scale, rule.name, reason, source, rule.tools)
    for match in _STATED.finditer(text):
        if category := _ALIASES.get(match[1].strip().lower()):
            yield Signal(category, 0.85 * scale, "stated", f"category stated as {category}", source)


def url_signals(url: str, fetched: dict[str, Any] | None) -> Iterator[Signal]:
    is_file = fetched is not None and fetched.get("file_type") not in ("html", "text", "empty")
    if is_file:
        # The URL is a download link; the downloaded file is classified on its own.
        yield Signal("web", 0.1, "url", "URL serves a file", url)
        return
    yield Signal("web", 0.6, "url", "HTTP URL supplied", url, ("whatweb", "burp", "ffuf"))
    if fetched:
        if fetched.get("forms"):
            yield Signal("web", 0.35, "forms", "page has a form", url, ("burp", "sqlmap"))
        if fetched.get("cookies"):
            yield Signal("web", 0.25, "cookies", "server sets cookies", url, ("burp",))


def correlate(
    files: Iterable[tuple[str, dict[str, Any]]], signals: Iterable[Signal]
) -> Iterator[Signal]:
    """Signals that only appear when separate pieces of evidence are seen together."""
    files = list(files)
    rules = {signal.rule for signal in signals}
    has_binary = any(kind == "elf" and not meta.get("role") for kind, meta in files)
    if not has_binary:
        return
    tools = ("checksec", "pwntools", "gdb")
    if any(meta.get("role") for _, meta in files):
        yield Signal(
            "pwn", 0.65, "with-libc", "binary supplied with its libc or loader", "correlation",
            (*tools, "one_gadget", "patchelf"),
        )  # fmt: skip
    if "d-remote" in rules:
        yield Signal(
            "pwn",
            0.55,
            "with-remote",
            "binary supplied with a remote service",
            "correlation",
            tools,
        )
    if "dockerfile" in rules:
        yield Signal(
            "pwn",
            0.35,
            "with-dockerfile",
            "binary supplied with a Dockerfile",
            "correlation",
            tools,
        )
