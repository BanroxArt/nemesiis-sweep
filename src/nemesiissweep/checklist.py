"""The short list of things to do, each tied to the sentence it comes from."""

from __future__ import annotations

from .sources import cite, url_of

STEPS: tuple[tuple[str, str], ...] = (
    (
        "Install Microsoft's Dec. 8 .NET Framework updates and the Dec. 10 out-of-band IIS update, "
        "then reboot.",
        "u42_patch",
    ),
    (
        "Confirm the patch from the installed updates on each server. A server that stopped answering the "
        "exploit request, or answers it with a 404 or an empty 200, may have been closed by an attacker "
        "and not patched.",
        "u42_notpatched",
    ),
    (
        "After patching, rotate the ASP.NET machine keys on every exposed server, keep them in step across a "
        "farm, and restart IIS. machinekey-audit's diff shows which keys actually changed.",
        "cisa_rotate",
    ),
    (
        "Read the IIS and HTTPERR logs back to at least Dec. 8, 2026 (scan --iis).",
        "cisa_logs",
    ),
    (
        "On any server that was reachable and unpatched after Dec. 8, collect process events, file "
        "listings and local accounts and run scan. Look first for w3wp.exe starting MSBuild.exe.",
        "u42_msbuild",
    ),
    (
        "If a high finding comes back, stop treating it as a patching task. The Sorry chain runs as "
        "SYSTEM on Exchange and starts encrypting within seconds.",
        "u42_seconds",
    ),
)


def render() -> str:
    out = []
    for i, (step, key) in enumerate(STEPS, 1):
        out.append(f"{i}. {step}")
        out.append(f"   basis: {cite(key)}")
        out.append(f"   {url_of(key)}")
    return "\n".join(out) + "\n"
