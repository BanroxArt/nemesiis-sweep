"""Verdict, text and JSON output."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from typing import Any

from . import __version__
from .model import Coverage, Finding, Severity
from .sources import SOURCES, Q, cite
from .timeutil import iso

PROBE_NOTE = (
    "Whether a server is patched is answered by its installed updates, not by whether it still "
    "answers a NemesIIS probe. Unit 42: " + cite("u42_notprobe")
)

VERDICTS = {
    "compromise_likely": (
        "At least one high finding. Treat the host as compromised and hand it to incident response."
    ),
    "investigate": "Medium findings only. Each needs an explanation before the host is called clean.",
    "leads_only": "Low or informational findings only. Read them; most will have an ordinary cause.",
    "nothing_found": (
        "Nothing matched. That does not clear the host: the Sorry chain runs in memory, and Unit 42 says "
        + cite("u42_files_only")
    ),
}


def verdict(findings: list[Finding]) -> str:
    top = max((f.severity for f in findings), default=None)
    if top is None:
        return "nothing_found"
    if top >= Severity.HIGH:
        return "compromise_likely"
    if top >= Severity.MEDIUM:
        return "investigate"
    return "leads_only"


def ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-int(f.severity), f.rule_id, f.where, f.when))


def to_json(findings: list[Finding], coverage: Coverage, since: datetime) -> dict[str, Any]:
    v = verdict(findings)
    counts = Counter(f.severity.label for f in findings)
    return {
        "tool": "nemesiis-sweep",
        "version": __version__,
        "since": iso(since),
        "verdict": v,
        "verdict_text": VERDICTS[v],
        "summary": {s.label: counts.get(s.label, 0) for s in sorted(Severity, reverse=True)},
        "probe_note": PROBE_NOTE,
        "findings": [f.to_json() for f in ordered(findings)],
        "coverage": {
            "inputs": dict(sorted(coverage.inputs.items())),
            "skipped": list(coverage.skipped),
            "notes": list(coverage.notes),
        },
        "sources": {
            k: {"quote": Q[k].text, "url": SOURCES[Q[k].source].url}
            for k in sorted({f.basis for f in findings} | {"u42_notprobe", "u42_files_only"})
        },
    }


def to_text(findings: list[Finding], coverage: Coverage, since: datetime) -> str:
    v = verdict(findings)
    lines = [f"nemesiis-sweep {__version__}  cutoff {iso(since)}", f"verdict: {v}", f"  {VERDICTS[v]}", ""]
    for f in ordered(findings):
        count = f" x{f.count}" if f.count > 1 else ""
        when = f"  [{f.when}]" if f.when else ""
        lines.append(f"{f.rule_id} {f.severity.label:<6} {f.title}{count}")
        lines.append(f"    where: {f.where}{when}")
        lines.append(f"    {f.detail}")
        for ev in f.evidence:
            lines.append(f"    > {ev}")
    if findings:
        lines.append("")
    lines.append("inputs: " + (", ".join(f"{k} {n}" for k, n in sorted(coverage.inputs.items())) or "none"))
    for s in coverage.skipped:
        lines.append(f"not checked: {s}")
    for n in coverage.notes:
        lines.append(f"note: {n}")
    lines.append("")
    lines.append(PROBE_NOTE)
    return "\n".join(lines) + "\n"


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
