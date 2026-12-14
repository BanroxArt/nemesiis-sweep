from __future__ import annotations

from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from nemesiissweep import iislog
from nemesiissweep.indicators import IOC_IPS
from nemesiissweep.model import Coverage, Severity
from nemesiissweep.rules import corroborate, make

from .conftest import exploit_uri, w3c_line, write_w3c


def rules(findings: list) -> list[str]:  # type: ignore[type-arg]
    return sorted(f.rule_id for f in findings)


def test_classify_strong_and_weak() -> None:
    t = iislog.classify(exploit_uri() + "?..?x")
    assert {"cookieless", "multidot", "winsxs", "overlong", "dotq"} <= t
    assert iislog.is_strong(t)
    assert iislog.classify("/index.aspx?page=2") == frozenset()
    ck = iislog.classify("/(S(abc123def))/default.aspx")
    assert ck == frozenset({"cookieless"}) and not iislog.is_strong(ck)
    uni = iislog.classify("/app/x%u201cy.aspx")
    assert uni == frozenset({"unicode"})
    assert iislog.classify("/a%E2%80%A8b") == frozenset({"unicode"})
    assert "vbcode" in iislog.classify("/x.aspx?q=CreateObject(%22WScript.Shell%22)")


def test_decode_uri_two_layers_and_percent_u() -> None:
    assert iislog.decode_uri("/%252e%252e%252e/") == "/.../"
    assert iislog.decode_uri("%u201c") == "\u201c"
    assert "winsxs" in iislog.classify("/%2e%2e%2e/Windows/%57inSxS/x.aspx")


def test_overlong_needs_dots_to_be_strong() -> None:
    t = iislog.classify("/" + "a" * 300)
    assert t == frozenset({"overlong"}) and not iislog.is_strong(t)


def test_parse_resets_fields_and_counts_malformed(tmp_path: Path) -> None:
    p = tmp_path / "u_ex261212.log"
    p.write_text(
        "#Fields: date time c-ip cs-uri-stem sc-status\n"
        "2026-12-12 10:00:00 192.0.2.1 /a.aspx 200\n"
        "broken line\n"
        "#Fields: date time c-ip cs-uri-stem cs-uri-query sc-status sc-bytes\n"
        "2026-12-12 10:00:01 192.0.2.2 /b.aspx q=1 500 0\n"
        "2026-12-12 10:00:02 - - - - -\n",
        encoding="utf-8",
    )
    stats = iislog.ParseStats()
    got = list(iislog.parse(p, stats))
    assert [r.uri for r in got] == ["/a.aspx", "/b.aspx?q=1", ""]
    assert got[1].status == 500 and got[1].bytes_sent == 0 and got[0].bytes_sent is None
    assert stats.malformed == 1 and stats.with_bytes == 1
    assert got[2].client == "" and got[2].status is None


def test_httperr_cs_uri(tmp_path: Path) -> None:
    p = tmp_path / "httperr1.log"
    p.write_text(
        "#Software: Microsoft HTTP API 2.0\n"
        "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason "
        "s-queuename\n"
        f"2026-12-12 10:00:00 192.0.2.7 5555 198.51.100.5 443 HTTP/1.1 GET {exploit_uri(5)} 400 - "
        "URL -\n",
        encoding="utf-8",
    )
    cov = Coverage()
    found = iislog.analyse([p], cov)
    assert "NSW100" in rules(found)
    assert any("HTTPERR" in n for n in cov.notes)


def test_lone_answered_500_is_a_lead_not_a_finding_of_compromise(tmp_path: Path) -> None:
    p = write_w3c(tmp_path / "a.log", [w3c_line("2026-12-09T08:00:00", exploit_uri(), status=500)])
    found = iislog.analyse([p], Coverage())
    assert rules(found) == ["NSW100", "NSW102"]
    assert all(f.severity is Severity.MEDIUM for f in found)
    assert "do not say whether a patched" in next(f for f in found if f.rule_id == "NSW102").detail


def test_corroboration_raises_web_rules_only_with_independent_backing() -> None:
    web = [make("NSW102", "w", "d"), make("NSW103", "w", "d")]
    assert [f.severity for f in web] == [Severity.MEDIUM, Severity.MEDIUM]
    corroborate(web)  # nothing else: unchanged
    assert [f.severity for f in web] == [Severity.MEDIUM, Severity.MEDIUM]
    weak = [*web, make("NSW413", "e", "d"), make("NSW501", "a", "d"), make("NSW100", "w", "d")]
    corroborate(weak)  # ordinary-cause findings do not back them up
    assert [f.severity for f in weak[:2]] == [Severity.MEDIUM, Severity.MEDIUM]
    strong = [*web, make("NSW208", "l", "d")]
    corroborate(strong)
    assert [f.severity for f in strong[:2]] == [Severity.HIGH, Severity.HIGH]
    assert "NSW208" in strong[0].detail


def test_lockout_then_404(tmp_path: Path) -> None:
    rows = [w3c_line("2026-12-12T07:00:00", exploit_uri(), status=500, client="192.0.2.20")]
    rows += [
        w3c_line(f"2026-12-12T{h:02d}:30:00", exploit_uri(), status=404, client="192.0.2.21")
        for h in (8, 9, 10, 11)
    ]
    p = write_w3c(tmp_path / "b.log", rows)
    found = iislog.analyse([p], Coverage())
    lock = [f for f in found if f.rule_id == "NSW103"]
    assert len(lock) == 1 and lock[0].count == 4
    assert "installed updates" in lock[0].detail
    assert lock[0].when.startswith("2026-12-12T08:30:00Z")


def test_only_404_is_not_a_lockout(tmp_path: Path) -> None:
    rows = [w3c_line(f"2026-12-12T{h:02d}:00:00", exploit_uri(), status=404) for h in range(5)]
    found = iislog.analyse([write_w3c(tmp_path / "c.log", rows)], Coverage())
    assert "NSW103" not in rules(found)


def test_lockout_reopened_and_locked_again(tmp_path: Path) -> None:
    s = [500, 404, 404, 404, 200, 404, 404, 404]
    rows = [
        w3c_line(f"2026-12-13T{h:02d}:00:00", exploit_uri(), status=c, nbytes=5000) for h, c in enumerate(s)
    ]
    found = iislog.analyse([write_w3c(tmp_path / "d.log", rows)], Coverage())
    assert [f.rule_id for f in found].count("NSW103") == 2


def test_empty_200(tmp_path: Path) -> None:
    rows = [w3c_line("2026-12-13T12:00:00", exploit_uri(), status=200, nbytes=180)]
    found = iislog.analyse([write_w3c(tmp_path / "e.log", rows)], Coverage())
    assert "NSW104" in rules(found) and "NSW102" not in rules(found)


def test_empty_200_threshold(tmp_path: Path) -> None:
    rows = [w3c_line("2026-12-13T12:00:00", exploit_uri(), status=200, nbytes=180)]
    found = iislog.analyse([write_w3c(tmp_path / "e.log", rows)], Coverage(), empty_bytes=100)
    assert "NSW104" not in rules(found) and "NSW102" in rules(found)


def test_no_sc_bytes_is_reported_as_not_checked(tmp_path: Path) -> None:
    fields = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status"
    row = "2026-12-13 12:00:00 198.51.100.5 GET /x.aspx - 443 192.0.2.1 UA 200"
    cov = Coverage()
    iislog.analyse([write_w3c(tmp_path / "f.log", [row], fields)], cov)
    assert any(s.startswith("NSW104") for s in cov.skipped)


def test_spread_across_one_block(tmp_path: Path) -> None:
    rows = [
        w3c_line(f"2026-12-13T09:{i:02d}:00", exploit_uri(3), client=f"203.0.113.{i + 1}", status=404)
        for i in range(19)
    ]
    found = iislog.analyse([write_w3c(tmp_path / "g.log", rows)], Coverage())
    spread = [f for f in found if f.rule_id == "NSW105"]
    assert len(spread) == 1 and spread[0].count == 19
    assert "203.0.113[.]0/24" in spread[0].where


def test_spread_below_threshold(tmp_path: Path) -> None:
    rows = [w3c_line("2026-12-13T09:00:00", exploit_uri(3), client=f"203.0.113.{i}") for i in range(1, 8)]
    found = iislog.analyse([write_w3c(tmp_path / "h.log", rows)], Coverage())
    assert "NSW105" not in rules(found)


def test_ioc_client_and_header(tmp_path: Path) -> None:
    ioc = sorted(IOC_IPS)[0]
    fields = "date time c-ip cs-uri-stem sc-status cs(X-ATOUXL)"
    rows = [f"2026-12-12 10:00:00 {ioc} /owa/ 404 hxxp://example.test/data.js"]
    found = iislog.analyse([write_w3c(tmp_path / "i.log", rows, fields)], Coverage())
    assert rules(found) == ["NSW106", "NSW107"]
    assert ioc not in found[0].detail  # defanged


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=400))
def test_classify_total(s: str) -> None:
    t = iislog.classify(s)
    assert isinstance(iislog.is_strong(t), bool)


@settings(max_examples=100, deadline=None)
@given(st.lists(st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=120), max_size=20))
def test_parse_never_raises(lines: list[str]) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x.log"
        p.write_text("#Fields: date time c-ip cs-uri-stem sc-status\n" + "\n".join(lines), encoding="utf-8")
        stats = iislog.ParseStats()
        list(iislog.parse(p, stats))
        assert stats.files == 1
