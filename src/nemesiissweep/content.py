"""Files copied off the host, read for content: ransom note, staged loaders, MSBuild projects.

Nothing here executes, decodes into memory beyond a few bytes, or writes
anything. Directory walks never follow links and stop at fixed limits.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import stat
from collections.abc import Iterable, Iterator
from pathlib import Path

from .errors import InputError
from .indicators import NOTE_SHA256, QTOX_ID, STAGING_PATHS
from .model import Coverage, Finding, Severity
from .redact import excerpt
from .rules import make
from .winpath import has_part, norm

MAX_FILES = 200_000
SNIFF_BYTES = 1024 * 1024
HASH_LIMIT = 8 * 1024 * 1024

_QTOX = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{76}(?![0-9A-Fa-f])")
_USING_TASK = re.compile(rb"(?is)<UsingTask\b[^>]*TaskFactory\s*=\s*\"([^\"]+)\"")
_CODE = re.compile(rb"(?is)<Code\b")
_B64_LINE = re.compile(rb"^[A-Za-z0-9+/=\r\n]+$")
_ASM = re.compile(r"[A-Za-z_][\w.]*?\.dll|App_[\w.]+|[A-Za-z_][\w]*(?:\.[\w]+)+(?=,)")

CACHE_PARTS = ("temporary asp.net files", "aspnet_cache")


def walk(root: Path) -> Iterator[Path]:
    """Regular files under root, links skipped, at most MAX_FILES."""
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) / d).is_symlink())
        for name in sorted(filenames):
            p = Path(dirpath) / name
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            seen += 1
            if seen > MAX_FILES:
                return
            yield p


def _rel(root: Path, p: Path) -> str:
    try:
        return str(p.relative_to(root)).replace("/", "\\")
    except ValueError:
        return str(p)


def _sniff(p: Path) -> bytes:
    with p.open("rb") as fh:
        return fh.read(SNIFF_BYTES)


def _sha256(p: Path) -> str | None:
    if p.stat().st_size > HASH_LIMIT:
        return None
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def b64_pe(head: bytes) -> bool:
    """Base64 text whose first decoded bytes are an MZ header ("TVq" is how that starts)."""
    body = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not body.startswith(b"TVq"):
        return False
    sample = re.sub(rb"\s+", b"", body[:4096])
    sample = sample[: len(sample) - len(sample) % 4]
    if len(sample) < 8 or not _B64_LINE.match(sample):
        return False
    try:
        return base64.b64decode(sample[:64], validate=True)[:2] == b"MZ"
    except (binascii.Error, ValueError):
        return False


def prestart_names(text: str) -> list[str]:
    """Assembly-like names in a preStartInitList.web. The format is not documented; this is a scrape."""
    names = sorted({m.group(0) for m in _ASM.finditer(text)})
    return names[:50]


def analyse(roots: Iterable[Path], coverage: Coverage) -> list[Finding]:
    out: list[Finding] = []
    for root in roots:
        if root.is_symlink() or not root.is_dir():
            raise InputError(f"{root}: --copied takes a directory (links are not followed)")
        n_files = 0
        for p in walk(root):
            n_files += 1
            rel = _rel(root, p)
            out.extend(_one(p, rel))
        coverage.add_input("copied directories")
        coverage.add_input("copied files", n_files)
    return out


def _in_cache_or_staging(nrel: str) -> bool:
    if any(has_part(nrel, part) for part in CACHE_PARTS):
        return True
    if any(rx.search(nrel) for rx, _ in STAGING_PATHS):
        return True
    return "\\windows\\temp\\h_" in f"\\{nrel}" or has_part(nrel, "nemesis_url")


def _one(p: Path, rel: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        head = _sniff(p)
    except OSError:
        return out
    nrel = norm(rel)
    name = nrel.rsplit("\\", 1)[-1]
    if name == "readme.md" or head[:200].lower().find(b"qtox") >= 0:
        digest = _sha256(p)
        if digest == NOTE_SHA256:
            out.append(make("NSW300", rel, "SHA-256 matches the ransom note in Unit 42's indicator table"))
    text = head.decode("utf-8", errors="replace")
    if QTOX_ID.lower() in text.lower():
        out.append(make("NSW301", rel, "contains the qTox ID from Unit 42's indicator table"))
    elif "qtox" in text.lower() and _QTOX.search(text):
        out.append(
            make(
                "NSW302",
                rel,
                "mentions qTox and carries a 76-hex-digit contact ID",
                evidence=[excerpt(text[:160])],
            )
        )
    if b64_pe(head):
        sev_high = _in_cache_or_staging(nrel)
        out.append(
            make(
                "NSW303",
                rel,
                "text file whose Base64 decodes to an MZ header"
                + (" inside a web cache or staging folder" if sev_high else ""),
                severity=None if sev_high else Severity.MEDIUM,
            )
        )
    m = _USING_TASK.search(head)
    if m and _CODE.search(head):
        factory = m.group(1).decode("ascii", errors="replace")
        staged = any(rx.search(nrel) for rx, _ in STAGING_PATHS)
        out.append(
            make(
                "NSW304",
                rel,
                f"MSBuild project with an inline task ({factory})"
                + (" at the Sorry staging path" if staged else ""),
                severity=Severity.HIGH if staged else None,
            )
        )
    if name == "prestartinitlist.web":
        names = prestart_names(text)
        out.append(
            make(
                "NSW305",
                rel,
                f"{len(names)} assembly-like name(s); compare with the application's bin folder",
                evidence=[excerpt(", ".join(names))] if names else [],
            )
        )
    return out
