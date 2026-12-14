from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest

from nemesiissweep import content
from nemesiissweep.errors import InputError
from nemesiissweep.indicators import QTOX_ID
from nemesiissweep.model import Coverage, Severity

PE_HEAD = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 48

PROJECT = b"""<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <UsingTask TaskName="T" TaskFactory="RoslynCodeTaskFactory"
             AssemblyFile="$(MSBuildToolsPath)\\Microsoft.Build.Tasks.Core.dll">
    <Task><Code Type="Class" Language="cs"><![CDATA[ /* synthetic, empty */ ]]></Code></Task>
  </UsingTask>
  <Target Name="Build"><T /></Target>
</Project>
"""


def put(root: Path, rel: str, data: bytes) -> Path:
    p = root.joinpath(*rel.split("/"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def scan(root: Path) -> list:  # type: ignore[type-arg]
    return content.analyse([root], Coverage())


def test_b64_pe() -> None:
    enc = base64.b64encode(PE_HEAD * 4)
    assert enc.startswith(b"TVq")
    assert content.b64_pe(enc)
    assert content.b64_pe(b"\xef\xbb\xbf" + enc[:40] + b"\r\n" + enc[40:])
    assert not content.b64_pe(base64.b64encode(b"hello world, plain text"))
    assert not content.b64_pe(b"TVq not base64 at all !!!")
    assert not content.b64_pe(b"")


def test_ransom_note_qtox(tmp_path: Path) -> None:
    put(tmp_path, "Exchange/README.md", f"Your files are encrypted.\nqTox: {QTOX_ID}\n".encode())
    put(tmp_path, "other/notes.md", ("qTox contact " + "AB" * 38 + "\n").encode())
    ids = sorted(f.rule_id for f in scan(tmp_path))
    assert ids == ["NSW301", "NSW302"]


def test_note_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    data = b"synthetic note body\n"
    monkeypatch.setattr(content, "NOTE_SHA256", hashlib.sha256(data).hexdigest())
    put(tmp_path, "x/README.md", data)
    assert [f.rule_id for f in scan(tmp_path)] == ["NSW300"]


def test_b64_loader_location_sets_severity(tmp_path: Path) -> None:
    enc = base64.b64encode(PE_HEAD * 8)
    put(tmp_path, "Windows/Microsoft.NET/Framework64/v4.0.30319/Temporary ASP.NET Files/root/a/l.txt", enc)
    put(tmp_path, "Users/Public/l.txt", enc)
    found = sorted(scan(tmp_path), key=lambda f: f.where)
    assert [f.rule_id for f in found] == ["NSW303", "NSW303"]
    sev = {("Temporary" in f.where): f.severity for f in found}
    assert sev[True] is Severity.HIGH and sev[False] is Severity.MEDIUM


def test_msbuild_inline(tmp_path: Path) -> None:
    put(tmp_path, "ProgramData/DeviceHealth_0a1b2c3d4e/project.xml", PROJECT)
    put(tmp_path, "src/build.proj", PROJECT)
    put(tmp_path, "src/plain.proj", b"<Project><Target Name='a'/></Project>")
    found = {f.where.replace("\\", "/"): f for f in scan(tmp_path)}
    assert found["ProgramData/DeviceHealth_0a1b2c3d4e/project.xml"].severity is Severity.HIGH
    assert found["src/build.proj"].severity is Severity.MEDIUM
    assert "RoslynCodeTaskFactory" in found["src/build.proj"].detail
    assert "src/plain.proj" not in found


def test_prestart_names(tmp_path: Path) -> None:
    put(
        tmp_path,
        "Temporary ASP.NET Files/root/a/b/preStartInitList.web",
        b"App_global.asax.abc123, Example.Web.Startup, Version=1.0.0.0\nphoenix_helper.dll\n",
    )
    f = scan(tmp_path)[0]
    assert f.rule_id == "NSW305" and f.severity is Severity.INFO
    assert "phoenix_helper.dll" in f.evidence[0]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_links_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    put(outside, "README.md", f"qTox {QTOX_ID}".encode())
    root = tmp_path / "root"
    root.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)
    (root / "file").symlink_to(outside / "README.md")
    assert scan(root) == []
    with pytest.raises(InputError):
        content.analyse([root / "link"], Coverage())


def test_not_a_directory(tmp_path: Path) -> None:
    f = put(tmp_path, "a.txt", b"x")
    with pytest.raises(InputError):
        content.analyse([f], Coverage())
