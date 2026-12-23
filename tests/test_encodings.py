import base64
import codecs
import hashlib
import time

import pytest

from ctfx.classification.rules import text_signals
from ctfx.detection.encodings import MAX_INPUT, MAX_RESULTS, looks_encoded, looks_shifted, peel
from ctfx.flag_detector import FlagDetector

PROSE = "The guard said that you can find the key in the box, but he will not say which one it is."


def rules(text):
    return {signal.rule for signal in text_signals(text, "text", "x")}


@pytest.mark.parametrize(
    ("wrap", "how"),
    [
        (lambda d: base64.b64encode(d.hex().encode()), "base64 > hex"),
        (lambda d: base64.b32encode(base64.b64encode(d)), "base32 > base64"),
        (lambda d: base64.b64encode(d)[::-1], "reversed > base64"),
        (base64.b85encode, "base85"),
        (lambda d: bytes(c ^ 0x5A for c in d).hex().encode(), "hex > xor 0x5a"),
        (lambda d: codecs.encode(d.hex(), "rot13").encode(), "rot13 > hex"),
    ],
)
def test_layers_are_undone_and_named(wrap, how):
    found = FlagDetector(["HICAS"]).scan(wrap(b"HICAS{many_layers_deep}") + b"\n")
    assert [(c.value, c.how) for c in found] == [("HICAS{many_layers_deep}", how)]


@pytest.mark.parametrize(
    ("before", "after"),
    [(b"nothing here\n", b"\n"), (b'cipher = "', b'"  # good luck\n'), (b"\x7fELF\0\1", b"\0\2")],
)
@pytest.mark.parametrize(
    ("wrap", "how"),
    [
        (lambda d: base64.b64encode(d).hex().encode(), "hex > base64"),
        (lambda d: base64.b32encode(base64.b64encode(d)), "base32 > base64"),
        (lambda d: base64.b64encode(d)[::-1], "reversed > base64"),
        (lambda d: bytes(c ^ 0x5A for c in d).hex().encode(), "hex > xor 0x5a"),
    ],
)
def test_layers_inside_other_content(wrap, how, before, after):
    found = FlagDetector(["HICAS"]).scan(before + wrap(b"HICAS{many_layers_deep}") + after)
    assert [(c.value, c.how) for c in found] == [("HICAS{many_layers_deep}", how)]


def test_base85_word_inside_text():
    value = base64.b85encode(b"HICAS{many_layers_deep}".hex().encode())
    found = FlagDetector(["HICAS"]).scan(b"decode this: " + value + b" now")
    assert [c.how for c in found] == ["base85 > hex"]


def test_many_encoded_values_stay_quick():
    lines = [
        base64.b64encode(hashlib.sha256(bytes([i % 256, i // 256])).digest()) for i in range(1400)
    ]
    started = time.monotonic()
    assert FlagDetector(["HICAS", "CTF", "flag"]).scan(b"\n".join(lines)) == []
    assert time.monotonic() - started < 5


def test_limits():
    data = b"HICAS{x_y_z}"
    for _ in range(12):
        data = base64.b64encode(data)
    assert FlagDetector(["HICAS"]).scan(data) == []  # deeper than is worth trying
    assert len(list(peel(b"QUJD" * 4000))) <= MAX_RESULTS
    assert list(peel(b"A" * (MAX_INPUT + 1))) == [] and list(peel(b"\0\1")) == []


@pytest.mark.parametrize(
    ("text", "name"),
    [
        (PROSE.encode().hex(), "hexadecimal"),
        (base64.b64encode(PROSE.encode()).decode(), "base64"),
        (base64.b32encode(PROSE.encode()).decode(), "base32"),
        (base64.b85encode(bytes(range(256))).decode(), "base85"),
    ],
)
def test_encoded_files(text, name):
    assert looks_encoded(text + "\n") == name and "encoded" in rules(text)


@pytest.mark.parametrize(
    "text", ["", PROSE, "short", "=" * 80, "a" * 80, "internationalisationandmore", "k=v\n" * 50]
)
def test_ordinary_text_is_not_encoded(text):
    assert looks_encoded(text) is None


def test_shifted_prose():
    moved = codecs.encode(PROSE, "rot13")
    assert looks_shifted(moved) and "shifted-text" in rules(moved)
    assert looks_shifted("A header line\n\n" + moved)
    names = "Copyright Jon Quill, Bram Voss, Zed Marlowe, Ivy Trask, Otto Lindqvist, Pim Haas"
    for text in (PROSE, names, "", "int main(void) { return x; }", "la la la la la la la la"):
        assert not looks_shifted(text), text


def test_network_text_and_keystream_code():
    assert "scan-report" in rules("PORT STATE\n22/tcp  open  ssh\n")
    router = "hostname r1\n!\ninterface GigabitEthernet0/0\n description x\n ip address 10.0.0.1 255.0.0.0\n"
    assert "router-config" in rules(router)
    assert "keystream" in {
        s.rule for s in text_signals("return bytes(a ^ b for a, b in zip(m, k))", "python", "x")
    }
    assert not {"scan-report", "router-config", "keystream"} & rules(PROSE)
