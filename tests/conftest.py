from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

W3C_FIELDS = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status sc-bytes"


def exploit_uri(depth: int = 60, cookie: str = "A") -> str:
    """A synthetic request with the traits Unit 42 lists. Not a working exploit: no payload."""
    pad = "/..." * depth
    return f"/(X({cookie})){pad}/Windows/WinSxS/amd64_example_component/default.aspx"


def w3c_line(
    t: str,
    uri: str,
    *,
    client: str = "192.0.2.10",
    status: int = 404,
    nbytes: int | None = 1245,
    query: str = "-",
    server: str = "198.51.100.5",
) -> str:
    date, _, time = t.partition("T")
    b = "-" if nbytes is None else str(nbytes)
    return f"{date} {time} {server} GET {uri} {query} 443 {client} Mozilla/5.0 {status} {b}"


def write_w3c(path: Path, rows: Iterable[str], fields: str = W3C_FIELDS) -> Path:
    body = ["#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0", f"#Fields: {fields}"]
    path.write_text("\n".join([*body, *rows]) + "\n", encoding="utf-8")
    return path


def write_jsonl(path: Path, rows: Iterable[dict[str, object]]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def sysmon(
    guid: str,
    image: str,
    cmd: str,
    *,
    parent_guid: str = "",
    parent_image: str = "",
    t: str = "2026-12-12 14:03:10.123",
    host: str = "EXCH01.corp.example",
) -> dict[str, object]:
    return {
        "EventID": 1,
        "UtcTime": t,
        "Computer": host,
        "ProcessGuid": "{" + guid + "}",
        "ParentProcessGuid": "{" + parent_guid + "}" if parent_guid else "",
        "Image": image,
        "CommandLine": cmd,
        "ParentImage": parent_image,
    }


W3WP = r"C:\Windows\System32\inetsrv\w3wp.exe"
CMD = r"C:\Windows\System32\cmd.exe"
MSBUILD = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe"
