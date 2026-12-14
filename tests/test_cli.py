from __future__ import annotations

import json
from pathlib import Path

import pytest

from nemesiissweep.cli import main

from .conftest import CMD, MSBUILD, W3WP, exploit_uri, sysmon, w3c_line, write_jsonl, write_w3c


def test_scan_high_exit_1_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = write_w3c(tmp_path / "u.log", [w3c_line("2026-12-12T14:03:00", exploit_uri(), status=500)])
    ev = write_jsonl(tmp_path / "e.jsonl", [sysmon("m", MSBUILD, "MSBuild.exe p.xml", parent_image=W3WP)])
    out = tmp_path / "r.json"
    rc = main(["scan", "--iis", str(log), "--events", str(ev), "--json", str(out)])
    assert rc == 1
    rep = json.loads(out.read_text())
    assert rep["verdict"] == "compromise_likely"
    assert rep["findings"][0]["severity"] == "high"
    assert rep["summary"]["high"] >= 2
    assert "u42_msbuild" in rep["sources"]
    text = capsys.readouterr().out
    assert "installed updates" in text and "NSW400" in text


def test_fail_on_levels(tmp_path: Path) -> None:
    ev = write_jsonl(tmp_path / "e.jsonl", [sysmon("c", CMD, "cmd /c whoami", parent_image=W3WP)])
    assert main(["scan", "--events", str(ev), "--quiet"]) == 0
    assert main(["scan", "--events", str(ev), "--quiet", "--fail-on", "medium"]) == 1
    assert main(["scan", "--events", str(ev), "--quiet", "--fail-on", "never"]) == 0


def test_nothing_found_is_not_clean(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = write_w3c(tmp_path / "u.log", [w3c_line("2026-12-12T14:03:00", "/owa/", status=200)])
    assert main(["scan", "--iis", str(log)]) == 0
    out = capsys.readouterr().out
    assert "nothing_found" in out and "does not clear the host" in out


def test_empty_inputs_exit_3(tmp_path: Path) -> None:
    p = tmp_path / "empty.txt"
    p.write_text("", encoding="utf-8")
    assert main(["scan", "--listing", str(p), "--quiet"]) == 3


def test_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan"]) == 2
    p = tmp_path / "x.txt"
    p.write_text("a\n", encoding="utf-8")
    assert main(["scan", "--listing", str(p), "--since", "soon"]) == 2
    assert main(["scan", "--listing", str(tmp_path / "missing.txt")]) == 2
    assert main(["scan", "--listing", str(p), "--spread", "0"]) == 2
    assert "nemesiis-sweep:" in capsys.readouterr().err


def test_since_option_changes_account_rules(tmp_path: Path) -> None:
    ev = write_jsonl(
        tmp_path / "e.jsonl",
        [{"EventID": 4720, "TimeCreated": "2026-12-01T00:00:00Z", "TargetUserName": "helper"}],
    )
    assert main(["scan", "--events", str(ev), "--quiet", "--fail-on", "medium"]) == 0
    assert main(["scan", "--events", str(ev), "--quiet", "--fail-on", "medium", "--since", "2026-11-01"]) == 1


def test_rules_indicators_checklist(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "NSW103" in out and "Unit 42" in out
    assert main(["indicators", "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert all("[.]" in r["value"] for r in rows if r["kind"] in ("ipv4", "url"))
    assert main(["indicators", "--format", "csv"]) == 0
    assert capsys.readouterr().out.startswith("kind,value,note")
    assert main(["checklist"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("1. ") and "cisa.gov" in out
