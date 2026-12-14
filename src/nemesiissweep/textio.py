"""Reading exported files without trusting them.

PowerShell 5.1 writes UTF-16LE with a BOM from ``Out-File`` and ``>``;
PowerShell 7 and ``Export-Csv -Encoding UTF8`` write UTF-8, sometimes with a
BOM. IIS writes its logs in UTF-8 or the ANSI code page. Size is capped so a
wrong file cannot exhaust memory, and symbolic links are never followed.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from .errors import InputError

MAX_BYTES = 256 * 1024 * 1024
MAX_LINE = 64 * 1024


def decode(data: bytes) -> str:
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    sample = data[:4096]
    # UTF-16LE without a BOM: ASCII text leaves every odd byte zero.
    if len(sample) >= 4 and sample[1::2].count(0) > len(sample) // 4:
        return data.decode("utf-16-le", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def _check(path: Path) -> int:
    if path.is_symlink():
        raise InputError(f"{path}: symbolic links are not followed")
    try:
        st = path.stat()
    except OSError as exc:
        raise InputError(f"{path}: {exc.strerror or exc}") from None
    if not path.is_file():
        raise InputError(f"{path}: not a regular file")
    if st.st_size > MAX_BYTES:
        raise InputError(f"{path}: {st.st_size} bytes is over the {MAX_BYTES} byte limit")
    return st.st_size


def read_text(path: Path) -> str:
    _check(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise InputError(f"{path}: {exc.strerror or exc}") from None
    return decode(data).replace("\x00", "")


def lines(path: Path) -> Iterator[str]:
    """Lines of a text file, each cut to MAX_LINE characters."""
    for line in read_text(path).splitlines():
        yield line[:MAX_LINE]
