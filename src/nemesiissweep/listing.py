"""File listings copied off the host: names and timestamps, no contents."""

from __future__ import annotations

import csv
import io
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import textio
from .indicators import STAGING_PATHS
from .model import Coverage, Finding
from .redact import excerpt
from .rules import make
from .timeutil import iso, parse_time
from .winpath import basename, dirname, has_part, lookalike_of, norm

SAMPLES = 5
WEB_PAGE = re.compile(r"\.(aspx|ashx|asmx|asax|ascx|master)$")
TEMP_ASPNET = "temporary asp.net files"


@dataclass(frozen=True)
class Entry:
    path: str
    created: datetime | None
    modified: datetime | None
    length: int | None
    source: str


_PATH_KEYS = ("fullname", "path", "fullpath", "name")
_MOD_KEYS = ("lastwritetimeutc", "lastwritetime", "modified", "mtime")
_CRE_KEYS = ("creationtimeutc", "creationtime", "created", "ctime")
_LEN_KEYS = ("length", "size")


def _pick(row: dict[str, str], keys: Iterable[str]) -> str:
    for k in keys:
        if row.get(k):
            return row[k]
    return ""


def read_listing(path: Path) -> list[Entry]:
    text = textio.read_text(path)
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#TYPE")]
    if not lines:
        return []
    head = [h.strip().strip('"').lower() for h in next(csv.reader([lines[0]]))]
    out: list[Entry] = []
    if any(k in head for k in _PATH_KEYS) and len(head) > 1:
        for raw in csv.DictReader(io.StringIO("\n".join(lines))):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items() if isinstance(v, str)}
            p = _pick(row, _PATH_KEYS)
            if not p:
                continue
            ln = _pick(row, _LEN_KEYS)
            out.append(
                Entry(
                    path=p,
                    created=parse_time(_pick(row, _CRE_KEYS)),
                    modified=parse_time(_pick(row, _MOD_KEYS)),
                    length=int(ln) if ln.isdigit() else None,
                    source=path.name,
                )
            )
        return out
    for ln in lines:
        p = ln.strip().strip('"')
        if p:
            out.append(Entry(p, None, None, None, path.name))
    return out


class _Bucket:
    def __init__(self) -> None:
        self.paths: list[str] = []
        self.count = 0
        self.first: datetime | None = None

    def add(self, e: Entry) -> None:
        self.count += 1
        if len(self.paths) < SAMPLES:
            self.paths.append(e.path)
        t = e.modified or e.created
        if t and (self.first is None or t < self.first):
            self.first = t


def analyse(paths: Iterable[Path], coverage: Coverage, since: datetime) -> list[Finding]:
    entries: list[Entry] = []
    for p in paths:
        got = read_listing(p)
        entries.extend(got)
        coverage.add_input("listing files")
        coverage.add_input("listed paths", len(got))
    if entries and all(e.modified is None and e.created is None for e in entries):
        coverage.skipped.append(
            "NSW205-NSW207 need timestamps; the listings have none (use the CSV collection command)"
        )

    out: list[Finding] = []
    sorry: dict[str, _Bucket] = defaultdict(_Bucket)
    tmp = _Bucket()
    winsxs_pages = _Bucket()
    new_dlls = _Bucket()
    readmes: dict[str, Entry] = {}

    for e in entries:
        n = norm(e.path)
        name = basename(n)
        when = iso(e.modified or e.created)
        if name.endswith(".sorry"):
            sorry[dirname(n)].add(e)
        elif name.endswith((".tmpab", ".tmpac")):
            tmp.add(e)
        if name == "readme.md":
            readmes[dirname(n)] = e
        for rx, what in STAGING_PATHS:
            if rx.search(n):
                out.append(make("NSW202", e.path, what, when=when))
        if name == "iisexpress_worker.exe":
            out.append(
                make("NSW203", e.path, "file name Unit 42 gives for the renamed XMRig miner", when=when)
            )
        in_sxs = has_part(n, "winsxs")
        if in_sxs and lookalike_of(basename(e.path), "default.aspx"):
            out.append(
                make(
                    "NSW204",
                    e.path,
                    "reads as default.aspx but is not; Unit 42 saw default.aspx renamed to defauIt.aspx "
                    "(capital I) to shut the exploit path to other attackers",
                    when=when,
                    evidence=[excerpt(_codepoints(basename(e.path)))],
                )
            )
        if in_sxs and WEB_PAGE.search(name) and e.modified and e.modified >= since:
            winsxs_pages.add(e)
        in_temp = has_part(n, TEMP_ASPNET)
        if in_temp and name == "prestartinitlist.web" and e.modified and e.modified >= since:
            out.append(
                make(
                    "NSW206",
                    e.path,
                    "changed on or after the cutoff; compare the assemblies it lists with the application's "
                    "own bin folder (copy it and run with --copied to list them)",
                    when=when,
                )
            )
        t = e.created or e.modified
        if in_temp and name.endswith(".dll") and t and t >= since:
            new_dlls.add(e)
        if (in_temp or has_part(n, "aspnet_cache")) and name.endswith(".exe"):
            out.append(make("NSW208", e.path, "executable in a compilation cache folder", when=when))

    for d, b in sorted(sorry.items()):
        out.append(
            make(
                "NSW200",
                d or "(root)",
                f"{b.count} file(s) ending .sorry",
                when=iso(b.first),
                count=b.count,
                evidence=[excerpt(p) for p in b.paths],
            )
        )
        if d in readmes:
            out.append(
                make(
                    "NSW209",
                    readmes[d].path,
                    "README.md in a folder with .sorry files; copy it and "
                    "run with --copied to check the hash and qTox ID",
                    when=iso(readmes[d].modified),
                )
            )
    if tmp.count:
        out.append(
            make(
                "NSW201",
                "listing",
                f"{tmp.count} .tmpab/.tmpac file(s)",
                when=iso(tmp.first),
                count=tmp.count,
                evidence=[excerpt(p) for p in tmp.paths],
            )
        )
    if winsxs_pages.count:
        out.append(
            make(
                "NSW205",
                "WinSxS",
                f"{winsxs_pages.count} web page file(s) written on or after "
                f"{iso(since)}. Servicing writes here too, so the December updates alone will show up; "
                "look for names that are not in the update's manifests.",
                when=iso(winsxs_pages.first),
                count=winsxs_pages.count,
                evidence=[excerpt(p) for p in winsxs_pages.paths],
            )
        )
    if new_dlls.count:
        out.append(
            make(
                "NSW207",
                "Temporary ASP.NET Files",
                f"{new_dlls.count} DLL(s) created on or after "
                f"{iso(since)}. Recompiles after the patch reboot create these too; the useful ones are "
                "those named in a changed preStartInitList.web.",
                when=iso(new_dlls.first),
                count=new_dlls.count,
                evidence=[excerpt(p) for p in new_dlls.paths],
            )
        )
    return out


def _codepoints(name: str) -> str:
    odd = [f"{ch}=U+{ord(ch):04X}" for ch in name if not ch.islower() and ch not in "._-"]
    return f"{name} ({', '.join(odd)})" if odd else name
