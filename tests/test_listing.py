from __future__ import annotations

from pathlib import Path

from nemesiissweep import listing
from nemesiissweep.model import Coverage, Severity
from nemesiissweep.timeutil import DEFAULT_SINCE

HEAD = '"FullName","Length","CreationTimeUtc","LastWriteTimeUtc"'


def csv_listing(path: Path, rows: list[tuple[str, str, str]]) -> Path:
    body = [HEAD] + [f'"{p}","100","{c}","{m}"' for p, c, m in rows]
    path.write_text("\n".join(body) + "\n", encoding="utf-8")
    return path


def run(path: Path) -> tuple[list[str], Coverage]:
    cov = Coverage()
    found = listing.analyse([path], cov, DEFAULT_SINCE)
    return sorted(f.rule_id for f in found), cov


def test_sorry_files_grouped_and_readme(tmp_path: Path) -> None:
    rows = [
        (rf"C:\Program Files\Microsoft\Exchange Server\V15\Bin\f{i}.dll.sorry", "", "") for i in range(30)
    ]
    rows.append((r"C:\Program Files\Microsoft\Exchange Server\V15\Bin\README.md", "", "2026-12-12T14:05:00Z"))
    rows.append((r"C:\inetpub\wwwroot\web.config.tmpac", "", ""))
    ids, _ = run(csv_listing(tmp_path / "l.csv", rows))
    assert ids == ["NSW200", "NSW201", "NSW209"]


def test_staging_paths(tmp_path: Path) -> None:
    rows = [
        (r"C:\ProgramData\DeviceHealth_0a1b2c3d4e\project.xml", "", ""),
        (r"C:\Windows\SystemTemp\nemesis_url\main_4312.txt", "", ""),
        (r"C:\Windows\Temp\H_a1b2c3\part01.txt", "", ""),
        (r"C:\ProgramData\DeviceHealth_short\project.xml", "", ""),
        (r"C:\Windows\Temp\H_zzzzzz\part01.txt", "", ""),
    ]
    ids, _ = run(csv_listing(tmp_path / "l.csv", rows))
    assert ids == ["NSW202", "NSW202", "NSW202"]


def test_winsxs_lookalike(tmp_path: Path) -> None:
    base = r"C:\Windows\WinSxS\amd64_example_31bf3856ad364e35_4.0.15912.0_none_0f1e2d3c4b5a6978"
    rows = [
        (base + r"\defauIt.aspx", "", "2026-12-12T14:06:00Z"),
        (base + r"\Default.aspx", "", "2026-01-01T00:00:00Z"),
        (base + "\\def\u0430ult.aspx", "", ""),
        (r"C:\inetpub\wwwroot\defauIt.aspx", "", ""),
    ]
    cov = Coverage()
    found = listing.analyse([csv_listing(tmp_path / "l.csv", rows)], cov, DEFAULT_SINCE)
    look = [f for f in found if f.rule_id == "NSW204"]
    assert len(look) == 2
    assert all(f.severity is Severity.HIGH for f in look)
    assert "U+0049" in look[0].evidence[0] or "U+0049" in look[1].evidence[0]
    assert "NSW205" in {f.rule_id for f in found}


def test_prestart_and_cache(tmp_path: Path) -> None:
    t = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\1a2b3c4d\5e6f7a8b"
    rows = [
        (t + r"\preStartInitList.web", "2026-11-01T00:00:00Z", "2026-12-13T03:10:00Z"),
        (t + r"\assembly\dl3\x.dll", "2026-12-13T03:09:00Z", "2026-12-13T03:09:00Z"),
        (t + r"\old.dll", "2026-10-01T00:00:00Z", "2026-10-01T00:00:00Z"),
        (r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ASPNET_Cache\iisexpress_worker.exe", "", ""),
    ]
    ids, _ = run(csv_listing(tmp_path / "l.csv", rows))
    assert ids == ["NSW203", "NSW206", "NSW207", "NSW208"]


def test_prestart_before_cutoff_is_quiet(tmp_path: Path) -> None:
    t = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\a\b"
    ids, _ = run(
        csv_listing(tmp_path / "l.csv", [(t + r"\preStartInitList.web", "", "2026-12-01T00:00:00Z")])
    )
    assert ids == []


def test_powershell51_type_line_and_us_dates(tmp_path: Path) -> None:
    p = tmp_path / "ps51.csv"
    p.write_text(
        "#TYPE Selected.System.IO.FileInfo\n"
        + HEAD
        + "\n"
        + '"C:\\Windows\\WinSxS\\x\\defauIt.aspx","1","12/12/2026 2:06:00 PM","12/12/2026 2:06:00 PM"\n',
        encoding="utf-16",
    )
    entries = listing.read_listing(p)
    assert entries[0].modified is not None and entries[0].modified.hour == 14
    ids, _ = run(p)
    assert "NSW204" in ids


def test_plain_listing_has_no_times(tmp_path: Path) -> None:
    p = tmp_path / "dir.txt"
    p.write_text("C:\\Windows\\WinSxS\\x\\defauIt.aspx\nC:\\data\\a.sorry\n", encoding="utf-8")
    ids, cov = run(p)
    assert ids == ["NSW200", "NSW204"]
    assert cov.skipped and "timestamps" in cov.skipped[0]


def test_forward_slashes_and_case(tmp_path: Path) -> None:
    # One glyph off default.aspx in any case is still worth a look inside WinSxS.
    p = tmp_path / "dir.txt"
    p.write_text("c:/windows/winsxs/x/DEFAUIT.ASPX\nc:/windows/winsxs/x/DEFAULT.ASPX\n", encoding="utf-8")
    ids, _ = run(p)
    assert ids == ["NSW204"]
