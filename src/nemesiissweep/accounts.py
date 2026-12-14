"""Local accounts from Get-LocalUser and Get-LocalGroupMember exports (ConvertTo-Json).

Windows PowerShell 5.1 serialises a single object as an object and several as
an array, writes dates as "/Date(ms)/" and SIDs as an object with a Value
field; PowerShell 7 writes ISO dates. All of those are accepted.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import textio
from .errors import InputError
from .model import Coverage, Finding
from .rules import make
from .timeutil import iso, parse_time

ADMINS_SID = "S-1-5-32-544"
INDICATOR_ACCOUNT = "nmsadm"


def is_indicator_name(name: str) -> bool:
    """The Unit 42 account name, with or without a trailing $ (the form that net user hides from its list)."""
    return name.strip().lower().removesuffix("$") == INDICATOR_ACCOUNT


@dataclass(frozen=True)
class Account:
    name: str
    sid: str
    enabled: bool | None
    password_last_set: datetime | None


def _load(path: Path) -> list[dict[str, Any]]:
    text = textio.read_text(path).lstrip("\ufeff").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise InputError(f"{path}: expected a JSON object or array")
    return [d for d in data if isinstance(d, dict)]


def _sid(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("Value", "")
    return str(value or "").upper()


def _field(obj: dict[str, Any], name: str) -> Any:
    for k, v in obj.items():
        if k.lower() == name.lower():
            return v
    return None


def read_users(path: Path) -> list[Account]:
    out: list[Account] = []
    for o in _load(path):
        enabled = _field(o, "Enabled")
        pls = _field(o, "PasswordLastSet")
        out.append(
            Account(
                name=str(_field(o, "Name") or ""),
                sid=_sid(_field(o, "SID")),
                enabled=enabled if isinstance(enabled, bool) else None,
                password_last_set=parse_time(str(pls)) if isinstance(pls, str) else None,
            )
        )
    return out


def read_members(path: Path) -> list[tuple[str, str]]:
    """(name without the machine prefix, SID) for each group member."""
    out: list[tuple[str, str]] = []
    for o in _load(path):
        name = str(_field(o, "Name") or "")
        out.append((name.rsplit("\\", 1)[-1], _sid(_field(o, "SID"))))
    return out


def analyse(
    users_path: Path | None, admins_path: Path | None, coverage: Coverage, since: datetime
) -> list[Finding]:
    users = read_users(users_path) if users_path else []
    members = read_members(admins_path) if admins_path else []
    if users_path:
        coverage.add_input("local accounts", len(users))
    if admins_path:
        coverage.add_input("Administrators members", len(members))
    if users_path and not admins_path:
        coverage.skipped.append("NSW501 needs --admins (Get-LocalGroupMember -SID S-1-5-32-544)")
    admin_sids = {sid for _, sid in members if sid}
    admin_names = {n.lower() for n, _ in members}
    out: list[Finding] = []
    for name, _ in members:
        if is_indicator_name(name):
            out.append(make("NSW500", f"Administrators: {name}", "member of local Administrators"))
    for a in users:
        if is_indicator_name(a.name) and a.name.lower() not in admin_names:
            out.append(make("NSW500", f"local account {a.name}", f"enabled={a.enabled}"))
        recent = a.password_last_set is not None and a.password_last_set >= since
        if not recent or a.enabled is False:
            continue
        is_admin = (a.sid and a.sid in admin_sids) or a.name.lower() in admin_names
        rule = "NSW501" if is_admin else "NSW502"
        out.append(
            make(
                rule,
                f"local account {a.name}",
                f"password last set {iso(a.password_last_set)}"
                + ("; member of Administrators" if is_admin else ""),
                when=iso(a.password_last_set),
            )
        )
    return out
