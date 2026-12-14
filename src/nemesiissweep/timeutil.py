"""Timestamps as PowerShell, the event log and IIS write them."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

DEFAULT_SINCE = datetime(2026, 12, 8, tzinfo=UTC)

# ConvertTo-Json in Windows PowerShell 5.1 writes DateTime as "\/Date(ms)\/";
# the backslashes are JSON escapes, so after decoding it is "/Date(ms)/".
_MS_DATE = re.compile(r"^\\?/Date\((-?\d+)(?:[+-]\d{4})?\)\\?/$")
_US = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4}) (\d{1,2}):(\d{2}):(\d{2})(?: ?([AaPp][Mm]))?$")


def parse_time(text: str) -> datetime | None:
    """Parse to an aware UTC datetime. Naive values are taken as UTC. None when unreadable."""
    s = text.strip()
    if not s:
        return None
    m = _MS_DATE.match(s)
    if m:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=int(m.group(1)))
    m = _US.match(s)
    if m:
        month, day, year, hour, minute, sec = (int(g) for g in m.groups()[:6])
        ampm = (m.group(7) or "").lower()
        if ampm == "pm" and hour < 12:
            hour += 12
        elif ampm == "am" and hour == 12:
            hour = 0
        try:
            return datetime(year, month, day, hour, minute, sec, tzinfo=UTC)
        except ValueError:
            return None
    iso = s.replace(" ", "T", 1) if re.match(r"^\d{4}-\d{2}-\d{2} \d", s) else s
    iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)  # .NET writes 7 fractional digits
    if iso.endswith("Z"):
        iso = iso[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def iso(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""
