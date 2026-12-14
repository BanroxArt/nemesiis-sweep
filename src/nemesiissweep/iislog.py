"""IIS W3C and HTTPERR logs: NemesIIS-pattern requests and what the server answered.

Spotting the request shape is the easy part and other tools already do it. The
part this module adds comes from Unit 42's Dec. 12-13 honeypot notes: the
answer a server gives to the pattern says less than it seems. Attackers who
got in first renamed the page the exploit needs, so later attempts got 404 on
a server that was still unpatched; another dropped a DLL that answers the
pattern with an empty 200. A scanner reading those answers would call the
server fixed. Here the answers are laid out over time, per server, so that
"it stopped answering" shows up as an event to explain rather than a pass.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote

from . import textio
from .indicators import IOC_HEADERS, IOC_IPS, ioc_hits
from .model import Coverage, Finding
from .redact import defang_ip, excerpt
from .rules import make

ANSWERED = frozenset({200, 500})
SAMPLE_CLIENTS = 5

_MULTIDOT = re.compile(r"[/\\]\.{3,}(?=[/\\?]|$)")
_COOKIELESS = re.compile(r"/\(([A-Za-z])\([^)/]*\)\)/")
_DOTQ = re.compile(r"\?\.{1,2}\?|\.\.\?")
_UNI_RAW = re.compile(r"(?i)%u20(?:1[89cd]|2[89])|%e2%80%(?:9[89cd]|a[89])")
_UNI_CHARS = frozenset("\u2018\u2019\u201c\u201d\u2028\u2029")
_VBCODE = re.compile(r"(?i)shared[\s_+]+sub[\s_+]+new|httpcontext[._]current|createobject|wscript[._]shell")
_PCT_U = re.compile(r"(?i)%u([0-9a-f]{4})")


def decode_uri(uri: str) -> str:
    """Percent-decoding as far as two layers, plus the IIS-specific %uXXXX form."""
    out = uri
    for _ in range(2):
        nxt = _PCT_U.sub(lambda m: chr(int(m.group(1), 16)), out)
        nxt = unquote(nxt, errors="replace")
        if nxt == out:
            break
        out = nxt
    return out


def classify(uri: str) -> frozenset[str]:
    """Which NemesIIS request traits a URI shows. Empty when none."""
    dec = decode_uri(uri)
    path = dec.split("?", 1)[0]
    hits: set[str] = set()
    if _MULTIDOT.search(dec):
        hits.add("multidot")
    if _COOKIELESS.search(dec):
        hits.add("cookieless")
    if "winsxs" in dec.lower():
        hits.add("winsxs")
    if _DOTQ.search(dec):
        hits.add("dotq")
    if _UNI_RAW.search(uri) or any(ch in _UNI_CHARS for ch in dec):
        hits.add("unicode")
    if len(path) > 259:
        hits.add("overlong")
    if _VBCODE.search(dec):
        hits.add("vbcode")
    return frozenset(hits)


def is_strong(traits: frozenset[str]) -> bool:
    if not traits:
        return False
    if "winsxs" in traits or "vbcode" in traits:
        return True
    if "cookieless" in traits and ({"multidot", "dotq"} & traits):
        return True
    if "overlong" in traits and "multidot" in traits:
        return True
    return len(traits) >= 3


@dataclass
class Request:
    source: str
    line: int
    ts: datetime | None
    client: str
    server: str
    uri: str
    status: int | None
    bytes_sent: int | None
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ParseStats:
    files: int = 0
    lines: int = 0
    malformed: int = 0
    with_bytes: int = 0
    httperr_files: int = 0


def _int(text: str) -> int | None:
    try:
        return int(text)
    except ValueError:
        return None


def _ts(date: str, time: str) -> datetime | None:
    if not date or not time:
        return None
    try:
        return datetime.fromisoformat(f"{date}T{time}").replace(tzinfo=UTC)
    except ValueError:
        return None


def parse(path: Path, stats: ParseStats) -> Iterator[Request]:
    """Yield requests from one W3C or HTTPERR file. A new #Fields line resets the columns."""
    stats.files += 1
    fields: list[str] = []
    counted_bytes = False
    is_httperr = False
    for n, line in enumerate(textio.lines(path), 1):
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                fields = line[len("#Fields:") :].split()
                if "sc-bytes" in fields and not counted_bytes:
                    stats.with_bytes += 1
                    counted_bytes = True
                if "cs-uri" in fields and "s-reason" in fields and not is_httperr:
                    stats.httperr_files += 1
                    is_httperr = True
            continue
        parts = line.split(" ")
        if not fields or len(parts) != len(fields):
            stats.malformed += 1
            continue
        stats.lines += 1
        row = {k: ("" if v == "-" else v) for k, v in zip(fields, parts, strict=True)}
        if "cs-uri" in row:
            uri = row["cs-uri"]
        else:
            uri = row.get("cs-uri-stem", "")
            if row.get("cs-uri-query"):
                uri = f"{uri}?{row['cs-uri-query']}"
        headers = {
            k[3:-1].lower(): v for k, v in row.items() if k.startswith("cs(") and k.endswith(")") and v
        }
        yield Request(
            source=path.name,
            line=n,
            ts=_ts(row.get("date", ""), row.get("time", "")),
            client=row.get("c-ip", ""),
            server=row.get("s-computername") or _show_ip(row.get("s-ip", "")) or path.parent.name or "?",
            uri=uri,
            status=_int(row.get("sc-status", "")),
            bytes_sent=_int(row.get("sc-bytes", "")),
            headers=headers,
        )


def _block(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def _iso(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ") if ts else "time unknown"


@dataclass
class _Agg:
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    statuses: Counter[int] = field(default_factory=Counter)
    sample: str = ""
    traits: set[str] = field(default_factory=set)

    def add(self, r: Request, traits: Iterable[str] = ()) -> None:
        self.count += 1
        if r.ts:
            self.first = r.ts if self.first is None or r.ts < self.first else self.first
            self.last = r.ts if self.last is None or r.ts > self.last else self.last
        if r.status is not None:
            self.statuses[r.status] += 1
        if not self.sample:
            self.sample = f"{r.source}:{r.line} {r.uri}"
        self.traits.update(traits)

    def span(self) -> str:
        if self.first is None:
            return "time unknown"
        if self.first == self.last:
            return _iso(self.first)
        return f"{_iso(self.first)} .. {_iso(self.last)}"

    def status_text(self) -> str:
        return ", ".join(f"{k}x{v}" for k, v in sorted(self.statuses.items())) or "no status logged"


def analyse(
    paths: Iterable[Path],
    coverage: Coverage,
    *,
    empty_bytes: int = 300,
    min_404: int = 3,
    spread: int = 8,
) -> list[Finding]:
    stats = ParseStats()
    strong: dict[tuple[str, str], _Agg] = defaultdict(_Agg)
    answered: dict[tuple[str, str], _Agg] = defaultdict(_Agg)
    empty200: dict[tuple[str, str], _Agg] = defaultdict(_Agg)
    weak: dict[str, _Agg] = defaultdict(_Agg)
    ioc: dict[tuple[str, str], _Agg] = defaultdict(_Agg)
    hdr: dict[tuple[str, str], _Agg] = defaultdict(_Agg)
    timeline: dict[str, list[Request]] = defaultdict(list)
    per_block: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
    block_status: dict[tuple[str, str, str], Counter[int]] = defaultdict(Counter)

    for path in paths:
        for r in parse(path, stats):
            traits = classify(r.uri)
            hits = ioc_hits(r.uri)
            if r.client in IOC_IPS:
                hits.append(defang_ip(r.client))
            if hits:
                ioc[(r.server, ", ".join(sorted(set(hits))))].add(r)
            for name in r.headers:
                if name in IOC_HEADERS:
                    hdr[(r.server, name.upper())].add(r)
            if not traits:
                continue
            if r.ts is not None:
                day = r.ts.strftime("%Y-%m-%d")
                block = _block(r.client)
                if block:
                    per_block[(r.server, block, day)][r.client] += 1
                    if r.status is not None:
                        block_status[(r.server, block, day)][r.status] += 1
            if not is_strong(traits):
                weak[r.server].add(r, traits)
                continue
            key = (r.server, r.client or "?")
            strong[key].add(r, traits)
            timeline[r.server].append(r)
            if r.status == 200 and r.bytes_sent is not None and r.bytes_sent <= empty_bytes:
                empty200[key].add(r, traits)
            elif r.status in ANSWERED:
                answered[key].add(r, traits)

    coverage.add_input("web log files", stats.files)
    coverage.add_input("web log lines", stats.lines)
    if stats.malformed:
        coverage.notes.append(
            f"{stats.malformed} web log line(s) did not match their #Fields header and were skipped"
        )
    if stats.httperr_files:
        coverage.notes.append(f"{stats.httperr_files} HTTPERR log file(s) read")
    if stats.files and stats.with_bytes < stats.files:
        coverage.skipped.append(
            f"NSW104 (empty 200) needs sc-bytes, which {stats.files - stats.with_bytes} of {stats.files} "
            "web log file(s) do not record. BytesSent is not in IIS's default field set."
        )

    out: list[Finding] = []
    by_server: dict[str, list[tuple[str, _Agg]]] = defaultdict(list)
    for (server, client), a in strong.items():
        by_server[server].append((client, a))
    for server, items in sorted(by_server.items()):
        total = _Agg()
        for _, a in items:
            total.count += a.count
            total.statuses.update(a.statuses)
            total.traits |= a.traits
            for t in (a.first, a.last):
                if t is not None:
                    total.first = t if total.first is None or t < total.first else total.first
                    total.last = t if total.last is None or t > total.last else total.last
        top = sorted(items, key=lambda ca: (-ca[1].count, ca[0]))[:SAMPLE_CLIENTS]
        evidence = [excerpt(top[0][1].sample)] + [
            f"{_show_ip(c)}: {a.count} request(s), {a.status_text()}, {a.span()}" for c, a in top
        ]
        out.append(
            make(
                "NSW100",
                server,
                f"{total.count} request(s) from {len(items)} address(es) with traits "
                f"{', '.join(sorted(total.traits))}; answers {total.status_text()}",
                when=total.span(),
                count=total.count,
                evidence=evidence,
            )
        )
    for (server, client), a in sorted(answered.items()):
        out.append(
            make(
                "NSW102",
                f"{server} from {_show_ip(client)}",
                f"{a.count} pattern request(s) answered {a.status_text()}. Unit 42: a 500 does not mean "
                "it failed, and check-only scanners prove execution with a 200. On its own this is a lead: "
                "the sources do not say whether a patched or filtered server also answers 500 or 200 to "
                "this shape.",
                when=a.span(),
                count=a.count,
                evidence=[excerpt(a.sample)],
            )
        )
    for (server, client), a in sorted(empty200.items()):
        out.append(
            make(
                "NSW104",
                f"{server} from {_show_ip(client)}",
                f"{a.count} pattern request(s) answered 200 with at most {empty_bytes} bytes sent. That "
                "is what the persistence DLL in Unit 42's cluster 3 does for requests without its secret "
                "header.",
                when=a.span(),
                count=a.count,
                evidence=[excerpt(a.sample)],
            )
        )
    for server, reqs in sorted(timeline.items()):
        out.extend(_lockouts(server, reqs, min_404))
    for server, a in sorted(weak.items()):
        out.append(
            make(
                "NSW101",
                server,
                f"{a.count} request(s) with one weak trait ({', '.join(sorted(a.traits))}); answers "
                f"{a.status_text()}",
                when=a.span(),
                count=a.count,
                evidence=[excerpt(a.sample)],
            )
        )
    for (server, block, day), clients in sorted(per_block.items()):
        light = [c for c, n in clients.items() if n <= 2]
        if len(light) >= spread:
            statuses = block_status[(server, block, day)]
            out.append(
                make(
                    "NSW105",
                    f"{server} from {_show_block(block)}",
                    f"{len(light)} addresses in {_show_block(block)} sent one or two pattern requests "
                    f"each on {day}; answers {', '.join(f'{k}x{v}' for k, v in sorted(statuses.items()))}",
                    when=day,
                    count=len(light),
                )
            )
    for (server, labels), a in sorted(ioc.items()):
        out.append(
            make(
                "NSW106",
                server,
                f"{a.count} request(s) involving {labels}; answers {a.status_text()}",
                when=a.span(),
                count=a.count,
                evidence=[excerpt(a.sample)],
            )
        )
    for (server, name), a in sorted(hdr.items()):
        out.append(
            make(
                "NSW107",
                server,
                f"{a.count} request(s) carried a {name} header. Unit 42 says the name changes every run, "
                "so its absence means nothing.",
                when=a.span(),
                count=a.count,
                evidence=[excerpt(a.sample)],
            )
        )
    return out


def _lockouts(server: str, reqs: list[Request], min_404: int) -> list[Finding]:
    timed = sorted((r for r in reqs if r.ts is not None), key=lambda r: (r.ts, r.line))
    out: list[Finding] = []
    last_answered: Request | None = None
    run: list[Request] = []

    def close() -> None:
        if last_answered is not None and len(run) >= min_404 and len(out) < 5:
            out.append(
                make(
                    "NSW103",
                    server,
                    f"pattern requests were answered {last_answered.status} up to {_iso(last_answered.ts)}, "
                    f"then {len(run)} in a row got 404 until {_iso(run[-1].ts)}. "
                    "Unit 42's cluster 1 attacker renamed the page the exploit needs so later attempts got "
                    "404 on a server that was still unpatched. Confirm the patch from installed updates, "
                    "not from this change.",
                    when=f"{_iso(run[0].ts)} .. {_iso(run[-1].ts)}",
                    count=len(run),
                    evidence=[excerpt(f"{last_answered.source}:{last_answered.line} {last_answered.uri}")],
                )
            )

    for r in timed:
        if r.status == 404:
            run.append(r)
            continue
        close()
        run = []
        if r.status in ANSWERED:
            last_answered = r
    close()
    return out


def _show_ip(ip: str) -> str:
    return defang_ip(ip) if ip.count(".") == 3 else ip


def _show_block(block: str) -> str:
    net, _, plen = block.partition("/")
    return f"{_show_ip(net)}/{plen}" if plen else _show_ip(net)
