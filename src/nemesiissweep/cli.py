"""Command line: scan, rules, indicators, checklist."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__, accounts, checklist, content, events, iislog, listing
from .errors import InputError
from .indicators import INDICATORS
from .model import Coverage, Finding, Severity
from .report import dumps, to_json, to_text, triage
from .rules import RULES, corroborate
from .sources import SOURCES, Q
from .timeutil import DEFAULT_SINCE, iso, parse_time

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nemesiis-sweep",
        description="Offline post-exploitation sweep for NemesIIS (CVE-2026-142748) on copied IIS and "
        "Exchange artefacts. Engineering checklist, not legal advice.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="read collected artefacts and report findings")
    s.add_argument("--iis", type=Path, action="append", default=[], metavar="LOG", help="W3C or HTTPERR log")
    s.add_argument("--listing", type=Path, action="append", default=[], metavar="FILE", help="file listing")
    s.add_argument("--copied", type=Path, action="append", default=[], metavar="DIR", help="copied files")
    s.add_argument("--events", type=Path, action="append", default=[], metavar="FILE", help="event export")
    s.add_argument("--users", type=Path, metavar="JSON", help="Get-LocalUser | ConvertTo-Json")
    s.add_argument("--admins", type=Path, metavar="JSON", help="Get-LocalGroupMember -SID S-1-5-32-544")
    s.add_argument(
        "--since", default=iso(DEFAULT_SINCE), help="cutoff for time-based rules (default %(default)s)"
    )
    s.add_argument(
        "--empty-bytes", type=int, default=300, metavar="N", help="largest sc-bytes counted as empty"
    )
    s.add_argument("--min-404", type=int, default=3, metavar="N", help="404s in a row that make a lock-out")
    s.add_argument("--spread", type=int, default=8, metavar="N", help="addresses in one /24 for NSW105")
    s.add_argument("--json", type=Path, metavar="OUT", help="write the JSON report here")
    s.add_argument("--text", type=Path, metavar="OUT", help="write the text report here")
    s.add_argument("--fail-on", default="high", choices=["high", "medium", "low", "info", "never"])
    s.add_argument("--quiet", action="store_true", help="no report on stdout")

    sub.add_parser("rules", help="list the rules and the sentence each rests on")
    i = sub.add_parser("indicators", help="print Unit 42's published indicators (defanged)")
    i.add_argument("--format", choices=["text", "csv", "json"], default="text")
    sub.add_parser("checklist", help="what to do, in order, with sources")
    return p


def _scan(a: argparse.Namespace) -> int:
    since = parse_time(a.since)
    if since is None:
        raise InputError(f"--since: cannot read {a.since!r} as a date or time")
    for name in ("empty_bytes", "min_404", "spread"):
        if getattr(a, name) < 0 or (name != "empty_bytes" and getattr(a, name) < 1):
            raise InputError(f"--{name.replace('_', '-')}: out of range")
    if not (a.iis or a.listing or a.copied or a.events or a.users or a.admins):
        raise InputError("scan needs at least one of --iis, --listing, --copied, --events, --users, --admins")
    cov = Coverage()
    found: list[Finding] = []
    found += iislog.analyse(a.iis, cov, empty_bytes=a.empty_bytes, min_404=a.min_404, spread=a.spread)
    found += listing.analyse(a.listing, cov, since)
    found += content.analyse(a.copied, cov)
    found += events.analyse(a.events, cov, since)
    if a.users or a.admins:
        found += accounts.analyse(a.users, a.admins, cov, since)
    _note_unread(a, cov)
    corroborate(found)
    report = to_json(found, cov, since)
    text = to_text(found, cov, since)
    if a.json:
        a.json.write_text(dumps(report), encoding="utf-8")
    if a.text:
        a.text.write_text(text, encoding="utf-8")
    if not a.quiet:
        sys.stdout.write(text)
    if triage(found, cov) == "insufficient_data":
        # An empty or unparseable input is an input error, not a clean result.
        sys.stderr.write("nemesiis-sweep: insufficient data: nothing readable in the inputs\n")
        return EXIT_USAGE
    if a.fail_on == "never":
        return EXIT_OK
    bar = Severity.parse(a.fail_on)
    return EXIT_FINDINGS if any(f.severity >= bar for f in found) else EXIT_OK


def _note_unread(a: argparse.Namespace, cov: Coverage) -> None:
    """An input that was given but gave nothing must show up as not checked, not as a clean section."""
    given = (
        (a.iis, "web log lines", "--iis: no request lines could be read, so NSW100-NSW107 did not run"),
        (a.listing, "listed paths", "--listing: no paths could be read, so NSW200-NSW209 did not run"),
        (a.copied, "copied files", "--copied: no files were found, so NSW300-NSW305 did not run"),
        (a.users, "local accounts", "--users: no accounts could be read, so NSW500-NSW502 did not run"),
        (a.admins, "Administrators members", "--admins: no members could be read, so NSW501 is incomplete"),
    )
    for opt, key, message in given:
        if opt and not cov.inputs.get(key):
            cov.skipped.append(message)


def _rules() -> str:
    out = []
    for r in RULES.values():
        q = Q[r.basis]
        out.append(f"{r.rule_id}  {r.severity.label:<6} {r.title}")
        out.append(f"        {SOURCES[q.source].publisher}: \u201c{q.text}\u201d")
    return "\n".join(out) + "\n"


def _indicators(fmt: str) -> str:
    rows = [{"kind": i.kind, "value": i.value, "note": i.note} for i in INDICATORS]
    if fmt == "json":
        return json.dumps(rows, indent=2) + "\n"
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=["kind", "value", "note"], lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
        return buf.getvalue()
    return "\n".join(f"{r['kind']:<15} {r['value']}  ({r['note']})" for r in rows) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.cmd == "scan":
            return _scan(args)
        if args.cmd == "rules":
            sys.stdout.write(_rules())
        elif args.cmd == "indicators":
            sys.stdout.write(_indicators(args.format))
        elif args.cmd == "checklist":
            sys.stdout.write(checklist.render())
        return EXIT_OK
    except InputError as exc:
        sys.stderr.write(f"nemesiis-sweep: {exc}\n")
        return EXIT_USAGE
