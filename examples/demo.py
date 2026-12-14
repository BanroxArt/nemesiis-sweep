"""Write a synthetic case to examples/case/ and run the scan over it.

Everything here is made up: host names under example domains, client
addresses from the RFC 5737 documentation ranges, no real payloads. Run from
the repository root:

    python examples/demo.py
"""

from __future__ import annotations

import base64
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASE = HERE / "case"
sys.path.insert(0, str(HERE.parent / "src"))

from nemesiissweep.cli import main  # noqa: E402

FIELDS = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status sc-bytes"
W3WP = r"C:\Windows\System32\inetsrv\w3wp.exe"
CMD = r"C:\Windows\System32\cmd.exe"
TEMP_ASPNET = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files"
SXS = r"C:\Windows\WinSxS\amd64_example-aspnet_b03f5f7f11d50a3a_4.0.15912.0_none_1a2b3c4d5e6f7081"


def exploit(depth: int = 70) -> str:
    return "/(X(A))" + "/..." * depth + "/Windows/WinSxS/amd64_example-aspnet/default.aspx"


def w3c(t: datetime, uri: str, client: str, status: int, nbytes: int, query: str = "-") -> str:
    return (
        f"{t:%Y-%m-%d %H:%M:%S} 198.51.100.5 GET {uri} {query} 443 {client} "
        f"Mozilla/5.0+(Windows+NT+10.0) {status} {nbytes}"
    )


def iis_log() -> str:
    rows: list[str] = []
    t0 = datetime(2026, 12, 12, 7, 0, tzinfo=UTC)
    for i in range(20):
        rows.append(w3c(t0 + timedelta(minutes=3 * i), "/owa/", f"192.0.2.{10 + i % 5}", 200, 18_240))
    rows.append(w3c(datetime(2026, 12, 12, 7, 58, 12, tzinfo=UTC), exploit(), "192.0.2.66", 500, 3_127))
    rows.append(w3c(datetime(2026, 12, 12, 7, 58, 13, tzinfo=UTC), exploit(), "192.0.2.66", 500, 3_127))
    for h in range(8, 13):
        rows.append(w3c(datetime(2026, 12, 12, h, 20, tzinfo=UTC), exploit(), "198.51.100.77", 404, 1_245))
    for i in range(12):
        t = datetime(2026, 12, 13, 9, 0, tzinfo=UTC) + timedelta(seconds=40 * i)
        rows.append(w3c(t, exploit(30), f"203.0.113.{20 + i}", 404, 1_245))
    rows.append(w3c(datetime(2026, 12, 13, 11, 2, tzinfo=UTC), exploit(), "192.0.2.88", 200, 164))
    rows.append(w3c(datetime(2026, 12, 13, 11, 5, tzinfo=UTC), "/ecp/", "192.0.2.12", 200, 9_120))
    head = ["#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0", f"#Fields: {FIELDS}"]
    return "\n".join([*head, *rows]) + "\n"


def sysmon(guid: str, t: str, image: str, cmd: str, parent: str = "", pimage: str = "") -> dict[str, object]:
    return {
        "EventID": 1,
        "UtcTime": t,
        "Computer": "EXCH01.corp.example",
        "ProcessGuid": "{" + guid + "}",
        "ParentProcessGuid": "{" + parent + "}" if parent else "",
        "Image": image,
        "CommandLine": cmd,
        "ParentImage": pimage,
        "User": "NT AUTHORITY\\SYSTEM",
    }


def events() -> list[dict[str, object]]:
    w = "00000000-0000-0000-0000-00000000w3wp"
    c = "00000000-0000-0000-0000-000000000cmd"
    return [
        sysmon(w, "2026-12-12 06:00:00.000", W3WP, 'w3wp.exe -ap "MSExchangeOWAAppPool"'),
        sysmon(
            "vbc-1",
            "2026-12-12 07:58:12.900",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe",
            "vbc.exe /noconfig @C:\\Windows\\TEMP\\abc.cmdline",
            w,
            W3WP,
        ),
        sysmon(c, "2026-12-12 07:58:13.400", CMD, "cmd.exe /c whoami & hostname", w, W3WP),
        sysmon(
            "msb-1",
            "2026-12-12 07:58:15.020",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe",
            r"MSBuild.exe C:\ProgramData\DeviceHealth_5f3a9c1e0b\project.xml",
            w,
            W3WP,
        ),
        sysmon(
            "net-1",
            "2026-12-12 07:58:16.300",
            r"C:\Windows\System32\net.exe",
            "net stop MSSQLSERVER /y",
            c,
            CMD,
        ),
        sysmon(
            "net-2",
            "2026-12-12 08:04:41.000",
            r"C:\Windows\System32\net.exe",
            "net user nmsadm Synthetic-Only-1 /add",
            c,
            CMD,
        ),
        sysmon(
            "reg-1",
            "2026-12-12 08:04:42.000",
            r"C:\Windows\System32\reg.exe",
            'reg add "HKLM\\System\\CurrentControlSet\\Control\\Terminal Server" /v fDenyTSConnections '
            "/t REG_DWORD /d 0 /f",
            c,
            CMD,
        ),
        sysmon(
            "tko-1",
            "2026-12-12 08:05:10.000",
            r"C:\Windows\System32\takeown.exe",
            r"takeown /f C:\Windows\WinSxS\amd64_example-aspnet /r /d y",
            "",
            r"C:\Windows\System32\svchost.exe",
        ),
        {
            "EventID": 4720,
            "TimeCreated": "2026-12-12T08:04:41Z",
            "Computer": "EXCH01.corp.example",
            "TargetUserName": "nmsadm",
        },
        {
            "EventID": 4732,
            "TimeCreated": "2026-12-12T08:04:41Z",
            "Computer": "EXCH01.corp.example",
            "TargetUserName": "Administrators",
            "TargetSid": "S-1-5-32-544",
            "MemberSid": "S-1-5-21-1111111111-2222222222-3333333333-1009",
        },
    ]


def listing() -> str:
    rows = [
        (rf"{SXS}\defauIt.aspx", "2026-12-12T08:05:11Z", "2026-11-20T10:00:00Z"),
        (
            rf"{TEMP_ASPNET}\owa\4c1e2a3b\9d8e7f6a\preStartInitList.web",
            "2026-10-02T09:00:00Z",
            "2026-12-13T13:40:00Z",
        ),
        (
            rf"{TEMP_ASPNET}\owa\4c1e2a3b\9d8e7f6a\assembly\dl3\0a\1b\App_Helper.dll",
            "2026-12-13T13:39:58Z",
            "2026-12-13T13:39:58Z",
        ),
        (
            r"C:\ProgramData\DeviceHealth_5f3a9c1e0b\project.xml",
            "2026-12-12T07:58:14Z",
            "2026-12-12T07:58:14Z",
        ),
        (
            r"C:\Program Files\Microsoft\Exchange Server\V15\Bin\Microsoft.Exchange.Data.dll.sorry",
            "2026-12-12T07:58:40Z",
            "2026-12-12T07:58:40Z",
        ),
        (
            r"C:\Program Files\Microsoft\Exchange Server\V15\Bin\web.config.tmpac",
            "2026-12-12T07:58:39Z",
            "2026-12-12T07:58:39Z",
        ),
        (
            r"C:\Program Files\Microsoft\Exchange Server\V15\Bin\README.md",
            "2026-12-12T07:58:41Z",
            "2026-12-12T07:58:41Z",
        ),
    ]
    head = '"FullName","Length","CreationTimeUtc","LastWriteTimeUtc"'
    return "\n".join([head] + [f'"{p}","1024","{c}","{m}"' for p, c, m in rows]) + "\n"


PROJECT = """<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <UsingTask TaskName="Noop" TaskFactory="RoslynCodeTaskFactory"
             AssemblyFile="$(MSBuildToolsPath)\\Microsoft.Build.Tasks.Core.dll">
    <Task><Code Type="Class" Language="cs"><![CDATA[ /* synthetic placeholder, no code */ ]]></Code></Task>
  </UsingTask>
  <Target Name="Build"><Noop /></Target>
</Project>
"""


def write_case() -> None:
    CASE.mkdir(exist_ok=True)
    (CASE / "u_ex261212.log").write_text(iis_log(), encoding="utf-8")
    (CASE / "events.jsonl").write_text("\n".join(json.dumps(e) for e in events()) + "\n", encoding="utf-8")
    (CASE / "listing.csv").write_text(listing(), encoding="utf-8")
    users = [
        {
            "Name": "Administrator",
            "Enabled": True,
            "SID": {"Value": "S-1-5-21-1111111111-2222222222-3333333333-500"},
            "PasswordLastSet": "/Date(1741000000000)/",
        },
        {
            "Name": "nmsadm",
            "Enabled": True,
            "SID": {"Value": "S-1-5-21-1111111111-2222222222-3333333333-1009"},
            "PasswordLastSet": "/Date(1797062681000)/",
        },
    ]
    admins = [
        {"Name": "EXCH01\\Administrator", "SID": {"Value": "S-1-5-21-1111111111-2222222222-3333333333-500"}},
        {"Name": "EXCH01\\nmsadm", "SID": {"Value": "S-1-5-21-1111111111-2222222222-3333333333-1009"}},
    ]
    (CASE / "users.json").write_text(json.dumps(users, indent=2) + "\n", encoding="utf-8")
    (CASE / "admins.json").write_text(json.dumps(admins, indent=2) + "\n", encoding="utf-8")
    copied = CASE / "copied"
    note = copied / "Program Files" / "Microsoft" / "Exchange Server" / "V15" / "Bin" / "README.md"
    note.parent.mkdir(parents=True, exist_ok=True)
    fake_id = "0123456789ABCDEF" * 4 + "0123456789AB"  # 76 hex digits, not the real one
    note.write_text(f"Synthetic ransom note for testing.\nqTox: {fake_id}\n", encoding="utf-8")
    proj = copied / "ProgramData" / "DeviceHealth_5f3a9c1e0b" / "project.xml"
    proj.parent.mkdir(parents=True, exist_ok=True)
    proj.write_text(PROJECT, encoding="utf-8")
    cache = (
        copied
        / "Windows"
        / "Microsoft.NET"
        / "Framework64"
        / "v4.0.30319"
        / "Temporary ASP.NET Files"
        / "owa"
    )
    cache.mkdir(parents=True, exist_ok=True)
    stub = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 112
    (cache / "loader.txt").write_bytes(base64.b64encode(stub) + b"\r\n")
    (cache / "preStartInitList.web").write_text("App_global.asax.x1y2z3\nApp_Helper.dll\n", encoding="utf-8")


def run() -> int:
    args = [
        "scan",
        "--iis", str(CASE / "u_ex261212.log"),
        "--events", str(CASE / "events.jsonl"),
        "--listing", str(CASE / "listing.csv"),
        "--copied", str(CASE / "copied"),
        "--users", str(CASE / "users.json"),
        "--admins", str(CASE / "admins.json"),
        "--json", str(HERE / "report.json"),
        "--text", str(HERE / "report.txt"),
        "--quiet",
    ]  # fmt: skip
    return main(args)


if __name__ == "__main__":
    write_case()
    raise SystemExit(run())
