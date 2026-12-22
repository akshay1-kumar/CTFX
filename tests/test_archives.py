import bz2
import gzip
import io
import lzma
import tarfile

import pytest
import samples

from ctfx.config.models import InputLimits
from ctfx.detection.archives import MB, Budget, unpack
from ctfx.detection.signatures import Sample, identify

DEFAULTS = {
    "max_file_mb": 10,
    "max_archive_depth": 3,
    "max_archive_files": 50,
    "max_archive_total_mb": 20,
    "max_archive_ratio": 100,
}


@pytest.fixture
def run(tmp_path):
    def go(data, label="a.bin", budget=None, **limits):
        source, target = tmp_path / "source", tmp_path / "out"
        source.write_bytes(data)
        target.mkdir(exist_ok=True)
        budget = budget or Budget(InputLimits(**DEFAULTS | limits))
        kind = identify(Sample.read(source))
        result = unpack(kind, source, label, target, budget)
        assert {p.parent for _, p in result.members} <= {target}
        assert {p for _, p in result.members} <= set(target.iterdir())
        return result

    return go


HOSTILE = [
    "../../etc/passwd",
    "/etc/shadow",
    "..\\..\\evil.exe",
    "a/../../b",
    "x" * 5000,
    "\x1b[2J",
    "..",
]


@pytest.mark.parametrize("make", [samples.zipped, samples.tarred])
def test_hostile_names_stay_inside_target(run, tmp_path, make):
    result = run(make(dict.fromkeys(HOSTILE, b"data")))
    assert len(result.members) == len(HOSTILE)
    assert all(path.read_bytes() == b"data" for _, path in result.members)
    assert {p.name for p in tmp_path.iterdir()} <= {"source", "out", "home"}


def test_tar_links_and_devices_are_not_created(run):
    data = samples.tarred({"link": b"through"}, links=[("link", "/etc/passwd")])
    buffer = io.BytesIO(data)
    with tarfile.open(fileobj=buffer, mode="a") as archive:
        info = tarfile.TarInfo("dev")
        info.type = tarfile.CHRTYPE
        archive.addfile(info)
    result = run(buffer.getvalue())
    assert [name for name, _ in result.members] == ["link"]
    assert not result.members[0][1].is_symlink()
    assert sum("link or device skipped" in note for note in result.notes) == 2


def test_duplicate_names_are_both_kept(run):
    result = run(samples.tarred({"d/a": b"1", "e/a": b"2"}))
    assert [path.read_bytes() for _, path in result.members] == [b"1", b"2"]


@pytest.mark.parametrize("wrap", [gzip.compress, lambda d: samples.zipped({"bomb": d, "x": b"1"})])
def test_ratio_limit_stops_bombs(run, wrap):
    result = run(wrap(bytes(15 * MB)))
    assert result.members == [] and "compression ratio" in result.notes[0]


def test_small_but_highly_compressible_file_is_fine(run):
    assert len(run(gzip.compress(bytes(5 * MB))).members) == 1


def test_file_limit_is_shared_between_archives(run):
    budget = Budget(InputLimits(**DEFAULTS | {"max_archive_files": 3}))
    data = samples.zipped({"a": b"1", "b": b"2"})
    assert len(run(data, budget=budget).members) == 2
    second = run(data, budget=budget)
    assert len(second.members) == 1 and "more than 3 files" in second.notes[0]


def test_total_size_limit(run):
    result = run(samples.tarred({"a": b"\x01" * (2 * MB)}), max_archive_total_mb=1)
    assert result.members == [] and "more than 1 MB unpacked" in result.notes[0]


def test_encrypted_members_are_counted(run):
    result = run(samples.zipped({"a": b"1", "b": b"2"}, encrypted=True))
    assert result.members == [] and result.encrypted == 2


@pytest.mark.parametrize("make", [samples.zipped, samples.tarred, lambda f: gzip.compress(f["a"])])
def test_damaged_archives_do_not_raise(run, make):
    data = make({"a": bytes(range(256)) * 40, "b": b"z" * 999})
    for cut in range(20, len(data), max(1, len(data) // 25)):
        unpack_damaged(run, data[:cut])
    middle = len(data) // 2
    unpack_damaged(run, data[:middle] + b"\xff" * 8 + data[middle + 8 :])


def unpack_damaged(run, data):
    result = run(data)
    for _, path in result.members:
        path.unlink()


def test_single_stream_names(run):
    assert run(gzip.compress(b"x"), "dir/a.tar.gz").members[0][0] == "a.tar"


@pytest.mark.parametrize(("module", "suffix"), [(bz2, "bz2"), (lzma, "xz"), (gzip, "gz")])
def test_single_stream_formats(run, module, suffix):
    result = run(module.compress(b"content"), f"note.{suffix}")
    assert [(name, path.read_bytes()) for name, path in result.members] == [("note", b"content")]
