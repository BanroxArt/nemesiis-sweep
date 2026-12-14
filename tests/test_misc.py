from __future__ import annotations

from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

from nemesiissweep.redact import defang, excerpt, refang
from nemesiissweep.timeutil import parse_time
from nemesiissweep.winpath import has_part, lookalike_of, norm


def test_defang_and_refang() -> None:
    s = "fetch http://192.0.2.1/data.js and https://evil.example/x"
    d = defang(s)
    assert "http://" not in d and "192.0.2[.]1" in d and "evil[.]example" in d
    assert refang("198.51.100[.]4") == "198.51.100.4"


def test_excerpt_escapes_and_caps() -> None:
    e = excerpt("a\u201cb\u2028c\x01" + "/..." * 50 + "x" * 500)
    assert "\\u201c" in e and "\\u2028" in e and "\\x01" in e
    assert "/...[x" in e and len(e) <= 240


@given(st.text(max_size=2000))
def test_excerpt_total(s: str) -> None:
    out = excerpt(s)
    assert len(out) <= 240 and "\n" not in out


def test_parse_time_forms() -> None:
    want = datetime(2026, 12, 12, 14, 6, tzinfo=UTC)
    assert parse_time("2026-12-12T14:06:00Z") == want
    assert parse_time("2026-12-12 14:06:00.000") == want
    assert parse_time("2026-12-12T06:06:00.0000000-08:00") == want
    assert parse_time("12/12/2026 2:06:00 PM") == want
    assert parse_time("/Date(1797084360000)/") == want
    assert parse_time("\\/Date(1797084360000)\\/") == want
    assert (
        parse_time("") is None
        and parse_time("yesterday") is None
        and parse_time("13/45/2026 1:00:00") is None
    )


def test_winpath() -> None:
    assert norm('"C:/Windows//WinSxS/"') == r"c:\windows\winsxs"
    assert has_part(r"c:\windows\winsxs\x", "winsxs") and not has_part(r"c:\winsxsold\x", "winsxs")
    assert lookalike_of("defauIt.aspx", "default.aspx")
    assert lookalike_of("def\uff41ult.aspx", "default.aspx")  # full-width a
    assert not lookalike_of("default.aspx", "default.aspx")
    assert not lookalike_of("defaults.aspx", "default.aspx")
