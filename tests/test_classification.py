import time

import pytest

from ctfx.classification import Signal, classify, rules
from ctfx.config import load_config


@pytest.fixture
def categories(paths):
    return load_config(paths, {}).categories


def signal(category, weight, rule="r", tools=()):
    return Signal(category, weight, rule, "because", "test", tools)


def test_scores_combine_and_equal_rules_count_once(categories):
    result = classify([signal("web", 0.5, "a"), signal("web", 0.5, "b")], categories)
    assert result.confidence == 0.75
    assert classify([signal("web", 0.5)] * 100, categories).confidence == 0.5
    assert classify([signal("web", 0.9, str(i)) for i in range(9)], categories).confidence == 0.98


def test_ranking_secondary_and_tools(categories):
    result = classify(
        [
            signal("forensics", 0.9, tools=("volatility3",)),
            signal("steganography", 0.5, tools=("zsteg",)),
            signal("web", 0.2, tools=("burp",)),
        ],
        categories,
    )
    assert (result.category, result.secondary_categories) == ("forensics", ["steganography"])
    assert result.recommended_tools[:2] == ["volatility3", "zsteg"]
    assert "burp" not in result.recommended_tools and result.scores["web"] == 0.2


def test_too_little_evidence_is_not_a_guess(categories):
    for signals in ([], [signal("web", 0.2)]):
        result = classify(signals, categories)
        assert (result.category, result.confidence) == ("misc", 0.0)


def test_disabled_category_is_left_out(paths, write_config):
    write_config("categories", "categories:\n  web:\n    enabled: false\n")
    config = load_config(paths, {}).categories
    assert classify([signal("web", 0.9), signal("crypto", 0.4)], config).category == "crypto"


@pytest.mark.parametrize(
    ("text", "category"),
    [
        ("n = " + "9" * 80 + "\ne = 65537\nc = " + "8" * 80, "crypto"),
        ("from Crypto.Cipher import AES", "crypto"),
        ("5f4dcc3b5aa765d61d8327deb882cf99", "crypto"),
        ("root:$6$salt$abcdefghijklmnop:1:2", "crypto"),
        ("from flask import Flask", "web"),
        ("POST /login HTTP/1.1\nHost: a", "web"),
        ('1.1.1.1 - - [x] "GET / HTTP/1.1" 200 5', "forensics"),
        ("Jan  1 10:00:00 host sshd[12]: Failed", "forensics"),
        ("apiVersion: v1\nkind: Pod", "cloud"),
        ('resource "aws_s3_bucket" "b" {}', "cloud"),
        ("print(eval(input('> ')))", "misc"),
        ("  401000: mov eax, 1", "reverse"),
    ],
)
def test_text_content(categories, text, category):
    assert classify(rules.text_signals(text, "text", "f"), categories).category == category


def test_unsafe_functions_only_count_in_c():
    assert not list(rules.text_signals("gets(x)", "python", "f"))
    assert [s.category for s in rules.text_signals("gets(x)", "c", "f")] == ["pwn"]


@pytest.mark.parametrize(
    ("text", "category"),
    [
        ("Category: Rev", "reverse"),
        ("**Category**: Binary Exploitation", "pwn"),
        ("I forgot my RSA key, decrypt this", "crypto"),
        ("What is hidden in the image?", "steganography"),
        ("Where was this photo taken?", "osint"),
        ("We captured packets with wireshark", "network"),
        ("Classic buffer overflow. nc pwn.example 1337", "pwn"),
        ("Bypass the login page: https://x.example", "web"),
        ("Have fun!", "misc"),
    ],
)
def test_descriptions(categories, text, category):
    assert classify(rules.description_signals(text, "d"), categories).category == category


def test_correlation_turns_reverse_into_pwn(categories):
    elf = ("elf", {"nx": True})
    libc = ("elf", {"role": "libc"})

    def result(files, text=""):
        signals = [s for kind, meta in files for s in rules.file_signals(kind, meta, "f")]
        signals += rules.description_signals(text, "d")
        return classify([*signals, *rules.correlate(files, signals)], categories).category

    assert result([elf]) == "reverse"
    assert result([elf, libc]) == "pwn"
    assert result([elf], "nc host.example 9001") == "pwn"
    assert result([libc]) == "misc"


@pytest.mark.parametrize(
    "unit",
    [
        "\n",
        " ",
        "a",
        "nc -a ",
        "SELECT a FROM b ",
        "category:",
        "#\n",
        "$6$a",
        '"GET ',
        "-----BEGIN ",
        "a.",
        "n=1",
        "\t\n",
        "- ",
    ],
)
def test_hostile_text_cannot_stall_the_rules(unit):
    text = (unit * 1_000_000)[:1_000_000]
    start = time.perf_counter()
    list(rules.text_signals(text, "c", "f"))
    list(rules.description_signals(text[:65536], "d"))
    assert time.perf_counter() - start < 10
