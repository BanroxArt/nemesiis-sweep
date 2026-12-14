"""Process creation and security events: what ran under the IIS worker.

Unit 42's Sorry chain never writes the encryptor to disk, so the process tree
is where it shows. Accepted input is whatever the event log was exported to:
JSON lines, a JSON array or CSV, with Sysmon event 1, Security 4688, 4698,
4699, 4720 and 4732 field names, flat or in Winlogbeat's ``winlog.event_data``
layout. Parents are resolved by Sysmon ProcessGuid when present, otherwise by
process ID and time, which is weaker because Windows reuses IDs.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import textio
from .errors import InputError
from .indicators import TASK_PATH, ioc_hits
from .model import Coverage, Finding, Severity
from .redact import excerpt, redact_secrets
from .rules import ESCALATE_UNDER_W3WP, make
from .timeutil import iso, parse_time
from .winpath import basename

MAX_DEPTH = 32
PROCESS_IDS = frozenset({1, 4688})

_ALIASES: dict[str, tuple[str, ...]] = {
    "time": ("utctime", "timecreated", "@timestamp", "timestamp", "time", "systemtime"),
    "eid": ("eventid", "event_id", "eventcode", "id"),
    "host": ("computer", "computername", "computer_name", "machinename", "hostname", "host"),
    "image": ("image", "newprocessname"),
    "cmd": ("commandline", "processcommandline"),
    "pimage": ("parentimage", "parentprocessname"),
    "pcmd": ("parentcommandline",),
    "guid": ("processguid",),
    "pguid": ("parentprocessguid",),
    "task": ("taskname",),
    "target": ("targetusername",),
    "target_sid": ("targetsid",),
    "member": ("membername", "membersid"),
    "user": ("user", "subjectusername"),
}

SHELLS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe"})
COMPILERS = frozenset({"vbc.exe", "csc.exe"})

_CERTUTIL_NET = re.compile(r"(?i)[-/]urlcache\b|\b(?:https?|ftp)://")
_CHUNK = re.compile(r"(?i)\bset\s+/p\s*=.*>>")
_POTATO = re.compile(r"(?i)\b(?:godpotato|efspotato)\b|\b\w*potato\w*\.exe\b")
_SQL = re.compile(r"(?i)mssql|sqlserver|sqlservr|sqlagent|mysql")
_STOP = re.compile(r"(?i)\bnet1?(?:\.exe)?\s+stop\b|\bsc(?:\.exe)?\s+stop\b|stop-service|taskkill")
_ADD_USER = re.compile(
    r"(?i)\bnet1?(?:\.exe)?\s+user\b.*\s/add\b|\bnet1?(?:\.exe)?\s+localgroup\s+administrators\b.*\s/add\b"
    r"|new-localuser|add-localgroupmember"
)
_REMOTE = re.compile(
    r"(?i)fdenytsconnections\b.*(?:/d\s+0\b|-value\s+0\b|\s0\s*$)|winrm(?:\.cmd)?\s+(?:quickconfig|qc)\b"
    r"|enable-psremoting|winrm/config/listener"
)
_REFLECT = re.compile(
    r"(?i)\[(?:system\.)?reflection\.assembly\]::load|reflection\.assembly\.load|assembly\]::load"
)


@dataclass
class Event:
    source: str
    n: int
    eid: int | None
    time: datetime | None
    host: str
    image: str
    cmd: str
    pimage: str
    pcmd: str
    pid: str
    ppid: str
    guid: str
    pguid: str
    task: str
    target: str
    target_sid: str
    member: str

    @property
    def is_process(self) -> bool:
        return self.eid in PROCESS_IDS or (self.eid is None and bool(self.image))


def _flatten(obj: dict[str, Any]) -> dict[str, str]:
    flat: dict[str, str] = {}

    def put(k: str, v: Any) -> None:
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            flat.setdefault(k.lower(), str(v))

    for k, v in obj.items():
        if isinstance(v, dict):
            for k2, v2 in v.items():
                if isinstance(v2, dict):
                    for k3, v3 in v2.items():
                        put(k3, v3)
                else:
                    put(
                        k2 if k.lower() in ("eventdata", "system", "winlog", "event_data") else f"{k}.{k2}",
                        v2,
                    )
                    put(k2, v2)
        else:
            put(k, v)
    return flat


def _get(row: dict[str, str], key: str) -> str:
    for alias in _ALIASES[key]:
        v = row.get(alias)
        if v:
            return v
    return ""


def _to_event(row: dict[str, str], source: str, n: int) -> Event:
    eid_text = _get(row, "eid")
    eid = int(eid_text) if eid_text.isdigit() else None
    if "newprocessid" in row:  # 4688: ProcessId is the creator
        pid, ppid = row.get("newprocessid", ""), row.get("processid", "")
    else:
        pid, ppid = row.get("processid", ""), row.get("parentprocessid", "")
    return Event(
        source=source,
        n=n,
        eid=eid,
        time=parse_time(_get(row, "time")),
        host=_get(row, "host").lower(),
        image=_get(row, "image"),
        cmd=_get(row, "cmd"),
        pimage=_get(row, "pimage"),
        pcmd=_get(row, "pcmd"),
        pid=_pid(pid),
        ppid=_pid(ppid),
        guid=_get(row, "guid").strip("{}").lower(),
        pguid=_get(row, "pguid").strip("{}").lower(),
        task=_get(row, "task"),
        target=_get(row, "target"),
        target_sid=_get(row, "target_sid"),
        member=_get(row, "member"),
    )


def _pid(text: str) -> str:
    t = text.strip().lower()
    if t.startswith("0x"):
        try:
            return str(int(t, 16))
        except ValueError:
            return t
    return t


def read_events(path: Path) -> list[Event]:
    text = textio.read_text(path).lstrip("\ufeff")
    rows: list[dict[str, str]] = []
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise InputError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from None
        rows = [_flatten(o) for o in data if isinstance(o, dict)]
    elif stripped.startswith("{"):
        for i, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                raise InputError(f"{path}:{i}: not a JSON object") from None
            if isinstance(obj, dict):
                rows.append(_flatten(obj))
    else:
        reader = csv.DictReader(io.StringIO(text))
        for raw in reader:
            rows.append(
                {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items() if isinstance(v, str)}
            )
    return [_to_event(r, path.name, i) for i, r in enumerate(rows, 1)]


class Tree:
    """Parent links between process creation events."""

    def __init__(self, events: list[Event]) -> None:
        self.by_guid: dict[str, Event] = {}
        self.by_pid: dict[tuple[str, str], list[Event]] = {}
        for e in events:
            if not e.is_process:
                continue
            if e.guid:
                self.by_guid[e.guid] = e
            if e.pid:
                self.by_pid.setdefault((e.host, e.pid), []).append(e)
        for lst in self.by_pid.values():
            lst.sort(key=lambda e: (e.time is None, e.time or datetime.min, e.n))

    def parent(self, e: Event) -> Event | None:
        if e.pguid:
            return self.by_guid.get(e.pguid)
        if not e.ppid:
            return None
        cands = self.by_pid.get((e.host, e.ppid), [])
        best: Event | None = None
        for c in cands:
            if c is e:
                continue
            if e.time is None or c.time is None or c.time <= e.time:
                best = c
        return best

    def chain(self, e: Event) -> list[str]:
        """Image names from the direct parent upward.

        The logged ParentImage wins over a resolved parent. When the two
        disagree (a reused process ID), the walk stops there rather than guess.
        """
        parent = self.parent(e)
        if e.pimage:
            names = [basename(e.pimage).lower()]
            if parent is not None and basename(parent.image).lower() != names[0]:
                return names
        elif parent is not None:
            names = [basename(parent.image).lower()]
        else:
            return []
        seen = {id(e)}
        cur = parent
        while cur is not None and len(names) < MAX_DEPTH:
            seen.add(id(cur))
            nxt = self.parent(cur)
            if nxt is None or id(nxt) in seen:
                if cur.pimage:
                    names.append(basename(cur.pimage).lower())
                break
            nxt_name = basename(nxt.image).lower()
            if cur.pimage and basename(cur.pimage).lower() != nxt_name:
                names.append(basename(cur.pimage).lower())
                break
            names.append(nxt_name)
            cur = nxt
        return names


def analyse(paths: Iterable[Path], coverage: Coverage, since: datetime) -> list[Finding]:
    events: list[Event] = []
    for p in paths:
        got = read_events(p)
        events.extend(got)
        usable = [e for e in got if e.eid is not None or e.image or e.cmd or e.task]
        coverage.add_input("event files")
        coverage.add_input("events", len(usable))
        if got and not usable:
            coverage.skipped.append(
                f"{p.name}: {len(got)} record(s) but none with an event ID, image, command line or task "
                "name, so none could be checked"
            )
    procs = [e for e in events if e.is_process]
    if events and not procs:
        coverage.skipped.append("NSW400-NSW412 need process creation events (Sysmon 1 or Security 4688)")
    if procs and not any(e.pimage or e.ppid or e.pguid for e in procs):
        coverage.skipped.append("process events carry no parent fields, so nothing can be tied to w3wp.exe")
    if procs and not any(e.guid for e in procs):
        coverage.notes.append("no ProcessGuid in the events; parents were matched by process ID and time")
    tree = Tree(events)
    seen: dict[tuple[str, str, str], Finding] = {}
    out: list[Finding] = []

    def emit(rule_id: str, e: Event, detail: str, under: bool, severity: Severity | None = None) -> None:
        if under and rule_id in ESCALATE_UNDER_W3WP:
            severity = Severity.HIGH
            detail += "; descends from w3wp.exe"
        text = redact_secrets(e.cmd or e.image or e.task or e.target)
        key = (rule_id, e.host, text.lower())
        if key in seen:
            seen[key].count += 1
            return
        f = make(
            rule_id,
            f"{e.host or '?'} {e.source}:{e.n}",
            detail,
            when=iso(e.time),
            evidence=[excerpt(text)] if text else [],
            severity=severity,
        )
        seen[key] = f
        out.append(f)

    for e in events:
        low = f"{e.image} {e.cmd}".lower()
        img = basename(e.image).lower()
        hits = ioc_hits(f"{e.image} {e.cmd} {e.task}")
        if "nmsadm" in f"{low} {e.target.lower()} {e.member.lower()}":
            hits.append("nmsadm")
        if hits:
            emit("NSW415", e, f"indicator(s): {', '.join(sorted(set(hits)))}", False)
        if TASK_PATH.search(e.task) or TASK_PATH.search(e.cmd):
            emit(
                "NSW411",
                e,
                f"task path matches \\Microsoft\\Windows\\DeviceHealth\\D<ID> (event {e.eid})",
                False,
            )
        if e.eid == 4720 and e.time and e.time >= since:
            emit("NSW413", e, f"account {e.target or '?'} created", False)
        if (
            e.eid == 4732
            and e.time
            and e.time >= since
            and (e.target_sid.upper() == "S-1-5-32-544" or e.target.lower() == "administrators")
        ):
            emit("NSW414", e, f"{e.member or '?'} added to {e.target or e.target_sid}", False)
        if not e.is_process:
            continue
        chain = tree.chain(e)
        direct = chain[0] if chain else ""
        under = "w3wp.exe" in chain
        if img == "msbuild.exe" and under:
            how = (
                "directly"
                if direct == "w3wp.exe"
                else "through " + " <- ".join(chain[: chain.index("w3wp.exe")])
            )
            emit("NSW400", e, f"MSBuild.exe started {how} by w3wp.exe", False)
        if direct == "w3wp.exe" and img in SHELLS:
            emit("NSW401", e, f"{img} with parent w3wp.exe", False)
        if direct == "w3wp.exe" and img in COMPILERS:
            emit(
                "NSW402",
                e,
                f"{img} with parent w3wp.exe; ASP.NET compiles pages this way too, so read the "
                "command line and what follows",
                False,
            )
        if "certutil" in low and _CERTUTIL_NET.search(e.cmd):
            emit("NSW403", e, "certutil fetching from a URL", under)
        if _CHUNK.search(e.cmd):
            emit("NSW404", e, "echo|set /p= appending to a file", under)
        if _POTATO.search(low):
            emit("NSW405", e, "potato-family tool name", False)
        takeown = img in ("takeown.exe", "icacls.exe") or re.search(r"(?i)(takeown|icacls)", e.cmd)
        if takeown and "winsxs" in low:
            emit("NSW406", e, "ownership or permissions changed under WinSxS", under)
        if _STOP.search(e.cmd) and _SQL.search(e.cmd):
            emit("NSW407", e, "database service stopped", under)
        if _ADD_USER.search(e.cmd):
            emit("NSW408", e, "local account or Administrators change", under)
        if _REMOTE.search(e.cmd):
            emit("NSW409", e, "remote access switched on", under)
        if img == "iisexpress_worker.exe" or "iisexpress_worker.exe" in low:
            emit("NSW410", e, "process name Unit 42 gives for the renamed XMRig miner", False)
        if _REFLECT.search(e.cmd):
            emit("NSW412", e, "assembly loaded from memory", under)
    return out
