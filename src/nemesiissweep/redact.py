"""Making text from an artefact safe to put in a report.

Attacker URLs and addresses are defanged so a report pasted into a ticket
does not carry a live link; control characters and the Unicode quotes and
line separators NemesIIS payloads use are shown as escapes; length is capped.
"""

from __future__ import annotations

import re

MAX_EXCERPT = 240

_URL = re.compile(r"(?i)\b(https?|ftp)://([^/\s:'\"|&;<>()`]+)")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
_USERINFO = re.compile(r"(?i)\b(https?|ftp)://[^/\s:@]+(?::[^/\s@]*)?@")
_INVISIBLE = re.compile("[\x00-\x08\x0b-\x1f\x7f\u2018\u2019\u201c\u201d\u2028\u2029\u200b-\u200f\ufeff]")


def defang_ip(ip: str) -> str:
    head, _, last = ip.rpartition(".")
    return f"{head}[.]{last}" if head else ip


def refang(text: str) -> str:
    return text.replace("[.]", ".").replace("hxxp", "http").replace("fxp", "ftp")


def defang(text: str) -> str:
    def url(m: re.Match[str]) -> str:
        scheme = m.group(1).lower().replace("http", "hxxp").replace("ftp", "fxp")
        head, dot, tail = m.group(2).rpartition(".")
        host = f"{head}[.]{tail}" if dot else m.group(2)
        return f"{scheme}://{host}"

    out = _URL.sub(url, text)
    return _IPV4.sub(lambda m: defang_ip(m.group(0)), out)


def escape_invisible(text: str) -> str:
    def one(m: re.Match[str]) -> str:
        cp = ord(m.group(0))
        return f"\\x{cp:02x}" if cp < 0x100 else f"\\u{cp:04x}"

    return _INVISIBLE.sub(one, text)


def excerpt(text: str, limit: int = MAX_EXCERPT) -> str:
    out = _USERINFO.sub(lambda m: f"{m.group(1)}://[redacted]@", text)
    out = defang(out)
    out = escape_invisible(out)
    out = out.replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")
    # Multi-dot padding can run to hundreds of characters; keep its shape, not its length.
    out = re.sub(r"(?:/\.{3,}){4,}/?", lambda m: f"/...[x{m.group(0).count('/.')}]/", out)
    if len(out) > limit:
        out = out[: limit - 3] + "..."
    return out
