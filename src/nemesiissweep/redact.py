"""Making text from an artefact safe to put in a report.

Attacker URLs and addresses are defanged so a report pasted into a ticket
does not carry a live link; control characters and the Unicode quotes and
line separators NemesIIS payloads use are shown as escapes; length is capped.

Command lines carry secrets: `net user NAME PASSWORD /add` is the case Unit 42
describes, and the same pass-through happens with `-Password` style options.
`redact_secrets` masks the password argument of the common forms before any
text reaches a report. It is a pattern list, not a guarantee: a secret in an
argument shape it does not know will still print, so treat reports as
sensitive (the README says so).
"""

from __future__ import annotations

import re

MAX_EXCERPT = 240

_URL = re.compile(r"(?i)\b(https?|ftp)://([^/\s:'\"|&;<>()`]+)")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
_USERINFO = re.compile(r"(?i)\b(https?|ftp)://[^/\s:@]+(?::[^/\s@]*)?@")
_INVISIBLE = re.compile("[\x00-\x08\x0b-\x1f\x7f\u2018\u2019\u201c\u201d\u2028\u2029\u200b-\u200f\ufeff]")


MASK = "[redacted]"

_NET = re.compile(r"(?i)\bnet1?(?:\.exe)?\"?\s+(user|use)\b")
_ARG = re.compile(r'"[^"]*"|\'[^\']*\'|[^\s"\']+')
_SEPARATORS = "&|;\r\n"

# Options whose value is a secret in any tool: -Password x, --password=x, /password:x, -pw x ...
_LONG_KEYS = (
    r"password|passwd|passin|passout|pass|pwd|pw|rp|secret|token|apikey|api-key|client-secret|"
    r"accesskey|access-key"
)
_OPTION = re.compile(rf"(?i)(?<![\w\\/.-])((?:--?|/)(?:{_LONG_KEYS}))(\s*[:=]\s*|\s+)(?=\S)")
# key=value and key:value: Password=x in a connection string, password= x for sc.exe, pass:x for openssl.
_KEYVALUE = re.compile(rf"(?i)(?<![\w-])((?:{_LONG_KEYS})\s*[=:]\s*)(?=\S)")
# Short -p / -P only where the tool is known to take a password there (-p is a port or a mode elsewhere).
_P_TOOLS = re.compile(
    r"(?i)\b(?:mysql|mysqladmin|mysqldump|psexec6?4?|certutil|plink|pscp|sshpass|winscp|sqlcmd|osql)\b"
)
_SHORT_P = re.compile(r"(?<![\w\\/.-])(-[pP])(\s*[=]\s*|\s+|(?=[^\s=-]))(?=\S)")
_SLASH_P = re.compile(r"(?i)(?<![\w\\/.-])(?<!set )(/p)(:)(?=\S)")
_SECURE = re.compile(r"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)(?=[\"'(\w$])(?!-)")
_SECURE_PIPE = re.compile(r"(?i)(\"[^\"]*\"|'[^']*')(\s*\|\s*ConvertTo-SecureString)")
_USERPASS = re.compile(r"(?i)(?<![\w-])(-u|--user|--proxy-user)(\s+|=)(?=\S)")


def _quote_aware_end(text: str, start: int) -> int:
    quote = ""
    for i in range(start, len(text)):
        c = text[i]
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c in _SEPARATORS:
            return i
    return len(text)


def _value_end(text: str, start: int) -> int:
    """End of the argument value that begins at `start`: a quoted string, a parenthesised
    expression such as (ConvertTo-SecureString "x" -AsPlainText -Force), or a bare word."""
    if start >= len(text):
        return start
    c = text[start]
    if c in "\"'":
        close = text.find(c, start + 1)
        return len(text) if close < 0 else close + 1
    if c == "(":
        depth = 0
        quote = ""
        for i in range(start, len(text)):
            ch = text[i]
            if quote:
                if ch == quote:
                    quote = ""
            elif ch in "\"'":
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i + 1
        return len(text)
    i = start
    while i < len(text) and not text[i].isspace() and text[i] not in "&|;\"'":
        i += 1
    return max(i, start + 1)


def _looks_like_option(text: str, start: int) -> bool:
    token = text[start:].split(None, 1)[0] if text[start:].strip() else ""
    return len(token) > 1 and token[0] in "-/" and token[1].isalpha()


def _mask_after(text: str, pattern: re.Pattern[str], *, skip_flags: bool = False) -> str:
    out: list[str] = []
    pos = 0
    for m in pattern.finditer(text):
        if m.start() < pos:
            continue
        vstart = m.end()
        if skip_flags and not m.group(2).strip() and _looks_like_option(text, vstart):
            continue  # "-p -f": the next token is another option, not a value
        vend = _value_end(text, vstart)
        if text[vstart:vend] == MASK:
            continue
        out.append(text[pos:vstart])
        out.append(MASK)
        pos = vend
    out.append(text[pos:])
    return "".join(out)


def _net_commands(text: str) -> str:
    """The password of `net user NAME PASSWORD` and `net use UNC PASSWORD` is a positional argument."""
    out: list[str] = []
    pos = 0
    for m in _NET.finditer(text):
        if m.start() < pos:
            continue
        end = _quote_aware_end(text, m.end())
        positional = [a for a in _ARG.finditer(text, m.end(), end) if not a.group(0).startswith("/")]
        idx = 1
        if m.group(1).lower() == "use":
            unc = next(
                (i for i, a in enumerate(positional) if a.group(0).strip("\"'").startswith("\\\\")), None
            )
            if unc is None:
                continue
            idx = unc + 1
        if len(positional) <= idx:
            continue
        arg = positional[idx]
        if arg.group(0) in ("*", MASK):
            continue  # `*` means "prompt for it": nothing typed, nothing to hide
        out.append(text[pos : arg.start()])
        out.append(MASK)
        pos = arg.end()
    out.append(text[pos:])
    return "".join(out)


def _user_pass(text: str) -> str:
    """curl -u user:password: keep the user name, mask what follows the first colon."""
    out: list[str] = []
    pos = 0
    for m in _USERPASS.finditer(text):
        if m.start() < pos:
            continue
        vstart = m.end()
        vend = _value_end(text, vstart)
        value = text[vstart:vend]
        quote = value[:1] if value[:1] in "\"'" else ""
        body = value.strip("\"'")
        user, colon, _ = body.partition(":")
        if not colon or body.startswith("-"):
            continue
        out.append(text[pos:vstart])
        out.append(f"{quote}{user}:{MASK}{quote}")
        pos = vend
    out.append(text[pos:])
    return "".join(out)


def redact_secrets(text: str) -> str:
    """Mask passwords and similar secrets in a command line or query string."""
    out = _net_commands(text)
    out = _SECURE_PIPE.sub(lambda m: MASK + m.group(2), out)
    out = _mask_after(out, _SECURE)
    out = _mask_after(out, _OPTION, skip_flags=True)
    out = _mask_after(out, _KEYVALUE)
    out = _mask_after(out, _SLASH_P)
    if _P_TOOLS.search(out):
        out = _mask_after(out, _SHORT_P, skip_flags=True)
    return _user_pass(out)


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
    out = redact_secrets(text)
    out = _USERINFO.sub(lambda m: f"{m.group(1)}://{MASK}@", out)
    out = defang(out)
    out = escape_invisible(out)
    out = out.replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")
    # Multi-dot padding can run to hundreds of characters; keep its shape, not its length.
    out = re.sub(r"(?:/\.{3,}){4,}/?", lambda m: f"/...[x{m.group(0).count('/.')}]/", out)
    if len(out) > limit:
        out = out[: limit - 3] + "..."
    return out
