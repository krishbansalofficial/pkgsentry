"""Safe archive extraction. Runs ONLY inside the sandbox container (tmpfs, no network, non-root).

Defends against path traversal, symlinks/hardlinks, device files and zip bombs.
Nothing extracted here is ever executed or imported.
"""

import io
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

MAX_TOTAL_BYTES = 300 * 1024 * 1024
MAX_FILES = 20_000
MAX_DEPTH = 3  # nested archives (datadog zip -> tgz -> ...)
ZIP_PASSWORDS = (b"infected",)
NESTED_SUFFIXES = (".tgz", ".tar.gz", ".tar", ".whl", ".zip", ".egg", ".tar.bz2")


class ExtractionError(Exception):
    pass


def _safe_rel(name: str) -> PurePosixPath | None:
    p = PurePosixPath(name.replace("\\", "/"))
    parts = [x for x in p.parts if x not in ("", ".")]
    if not parts or p.is_absolute() or ".." in parts or ":" in parts[0]:
        return None
    return PurePosixPath(*parts)


class _Budget:
    def __init__(self) -> None:
        self.bytes = 0
        self.files = 0

    def take(self, n: int) -> None:
        self.bytes += n
        self.files += 1
        if self.bytes > MAX_TOTAL_BYTES or self.files > MAX_FILES:
            raise ExtractionError("archive exceeds size/file budget (possible zip bomb)")


def _write(dest: Path, rel: PurePosixPath, data: bytes, budget: _Budget) -> Path:
    budget.take(len(data))
    out = dest.joinpath(*rel.parts)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    out.chmod(0o444)  # never executable
    return out


def _read_limited(f, limit: int) -> bytes:
    data = f.read(limit + 1)
    if len(data) > limit:
        raise ExtractionError("member too large")
    return data


def _extract_zip(data: bytes, dest: Path, budget: _Budget) -> list[Path]:
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        encrypted = any(i.flag_bits & 0x1 for i in zf.infolist())
        pwd = ZIP_PASSWORDS[0] if encrypted else None
        for info in zf.infolist():
            if info.is_dir():
                continue
            # symlinks in zip: unix mode in external_attr high bits
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            rel = _safe_rel(info.filename)
            if rel is None:
                continue
            with zf.open(info, pwd=pwd) as f:
                out.append(_write(dest, rel, _read_limited(f, MAX_TOTAL_BYTES - budget.bytes), budget))
    return out


def _extract_tar(data: bytes, dest: Path, budget: _Budget) -> list[Path]:
    out = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in tf:
            if not m.isfile():  # skips symlinks, hardlinks, devices, fifos
                continue
            rel = _safe_rel(m.name)
            if rel is None:
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            out.append(_write(dest, rel, _read_limited(f, MAX_TOTAL_BYTES - budget.bytes), budget))
    return out


def _is_zip(data: bytes) -> bool:
    return data[:4] == b"PK\x03\x04"


def extract(archive: Path, dest: Path, depth: int = 0, budget: _Budget | None = None) -> list[Path]:
    """Extract archive into dest, recursing into nested package archives."""
    budget = budget or _Budget()
    data = archive.read_bytes()
    try:
        files = _extract_zip(data, dest, budget) if _is_zip(data) else _extract_tar(data, dest, budget)
    except (zipfile.BadZipFile, tarfile.TarError, RuntimeError, EOFError, OSError) as e:
        raise ExtractionError(f"cannot read archive: {e}") from e
    if depth >= MAX_DEPTH:
        return files
    result = []
    for f in files:
        if f.name.lower().endswith(NESTED_SUFFIXES) and depth < MAX_DEPTH:
            sub = f.parent / (f.name + ".x")
            try:
                result.extend(extract(f, sub, depth + 1, budget))
                continue
            except ExtractionError:
                pass  # not actually an archive; analyze as a plain file
        result.append(f)
    return result
