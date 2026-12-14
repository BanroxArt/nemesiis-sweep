from __future__ import annotations

import json
from pathlib import Path

from nemesiissweep import accounts
from nemesiissweep.model import Coverage
from nemesiissweep.timeutil import DEFAULT_SINCE


def ms(y: int, mo: int, d: int) -> str:
    from datetime import UTC, datetime

    return f"/Date({int(datetime(y, mo, d, tzinfo=UTC).timestamp() * 1000)})/"


def users_file(tmp_path: Path) -> Path:
    data = [
        {
            "Name": "Administrator",
            "Enabled": True,
            "SID": {"Value": "S-1-5-21-1-2-3-500"},
            "PasswordLastSet": ms(2025, 3, 1),
        },
        {
            "Name": "nmsadm",
            "Enabled": True,
            "SID": {"Value": "S-1-5-21-1-2-3-1009"},
            "PasswordLastSet": ms(2026, 12, 12),
        },
        {
            "Name": "svc_report",
            "Enabled": True,
            "SID": {"Value": "S-1-5-21-1-2-3-1010"},
            "PasswordLastSet": "2026-12-13T09:00:00.0000000-08:00",
        },
        {
            "Name": "old_temp",
            "Enabled": False,
            "SID": {"Value": "S-1-5-21-1-2-3-1011"},
            "PasswordLastSet": ms(2026, 12, 12),
        },
    ]
    p = tmp_path / "users.json"
    p.write_text(json.dumps(data), encoding="utf-16")
    return p


def admins_file(tmp_path: Path) -> Path:
    data = [
        {"Name": "EXCH01\\Administrator", "SID": {"Value": "S-1-5-21-1-2-3-500"}},
        {"Name": "EXCH01\\nmsadm", "SID": {"Value": "S-1-5-21-1-2-3-1009"}},
    ]
    p = tmp_path / "admins.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def test_accounts(tmp_path: Path) -> None:
    found = accounts.analyse(users_file(tmp_path), admins_file(tmp_path), Coverage(), DEFAULT_SINCE)
    ids = sorted((f.rule_id, f.where) for f in found)
    assert ids == [
        ("NSW500", "Administrators: nmsadm"),
        ("NSW501", "local account nmsadm"),
        ("NSW502", "local account svc_report"),
    ]


def test_trailing_dollar_is_the_same_name(tmp_path: Path) -> None:
    for name in ("nmsadm$", "NMSADM", "nmsadm "):
        p = tmp_path / "u.json"
        p.write_text(
            json.dumps([{"Name": name, "Enabled": True, "SID": "S-1-5-21-9-9-9-1001"}]), encoding="utf-8"
        )
        found = accounts.analyse(p, None, Coverage(), DEFAULT_SINCE)
        assert [f.rule_id for f in found] == ["NSW500"], name
    p.write_text(json.dumps([{"Name": "nmsadm2", "Enabled": True}]), encoding="utf-8")
    assert accounts.analyse(p, None, Coverage(), DEFAULT_SINCE) == []


def test_single_object_and_no_admins(tmp_path: Path) -> None:
    p = tmp_path / "one.json"
    p.write_text(
        json.dumps({"Name": "nmsadm", "Enabled": True, "SID": "S-1-5-21-9-9-9-1001"}), encoding="utf-8"
    )
    cov = Coverage()
    found = accounts.analyse(p, None, cov, DEFAULT_SINCE)
    assert [f.rule_id for f in found] == ["NSW500"]
    assert cov.skipped
