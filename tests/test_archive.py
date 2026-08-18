"""Safe extraction: traversal, links, bombs, nesting. Synthetic archives only."""

import io
import tarfile
import zipfile

import pytest

from analyzer import archive
from analyzer.neuter import dump_result, load_result, xor


def make_tar(tmp_path, members: dict[str, bytes], links: dict[str, str] | None = None, name: str = "a.tgz"):
    p = tmp_path / name
    with tarfile.open(p, "w:gz") as tf:
        for n, data in members.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for n, target in (links or {}).items():
            ti = tarfile.TarInfo(n)
            ti.type = tarfile.SYMTYPE
            ti.linkname = target
            tf.addfile(ti)
    return p


def test_tar_traversal_and_symlinks_are_dropped(tmp_path):
    p = make_tar(
        tmp_path,
        {"package/index.js": b"ok", "../../evil.js": b"x", "/abs.js": b"x"},
        {"package/link": "/etc/passwd"},
    )
    out = tmp_path / "out"
    files = archive.extract(p, out)
    assert [f.relative_to(out).as_posix() for f in files] == ["package/index.js"]
    assert not (tmp_path / "evil.js").exists()


def test_zip_traversal_dropped(tmp_path):
    p = tmp_path / "a.zip"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("pkg/a.py", "x")
        zf.writestr("../escape.py", "x")
    files = archive.extract(p, tmp_path / "out")
    assert [f.name for f in files] == ["a.py"]


def test_budget_blocks_bombs(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "MAX_TOTAL_BYTES", 1000)
    p = make_tar(tmp_path, {"a": b"0" * 600, "b": b"0" * 600})
    with pytest.raises(archive.ExtractionError):
        archive.extract(p, tmp_path / "out")


def test_file_count_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "MAX_FILES", 3)
    p = make_tar(tmp_path, {f"f{i}": b"x" for i in range(5)})
    with pytest.raises(archive.ExtractionError):
        archive.extract(p, tmp_path / "out")


def test_nested_archives(tmp_path):
    inner = make_tar(tmp_path, {"package/index.js": b"inner"}, name="inner.tgz")
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.write(inner, "sample/pkg-1.0.tgz")
    files = archive.extract(outer, tmp_path / "out")
    assert [f.read_bytes() for f in files] == [b"inner"]


def test_garbage_raises(tmp_path):
    p = tmp_path / "x.tgz"
    p.write_bytes(b"not an archive")
    with pytest.raises(archive.ExtractionError):
        archive.extract(p, tmp_path / "out")


def test_neuter_roundtrip():
    data = bytes(range(256)) * 3
    assert xor(xor(data)) == data and xor(data) != data
    assert load_result(dump_result({"a": [1, "x"]})) == {"a": [1, "x"]}
