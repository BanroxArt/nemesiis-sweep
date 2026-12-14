"""The rule table. Every rule names the sentence in ``sources.Q`` it rests on."""

from __future__ import annotations

from .model import Finding, Rule, Severity

H, M, L, INFO = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO

_TABLE = [
    # Web server logs (W3C and HTTPERR)
    Rule("NSW100", M, "NemesIIS-pattern request", "u42_logs"),
    Rule("NSW101", L, "single weak NemesIIS indicator in a request", "cisa_logs"),
    Rule("NSW102", M, "NemesIIS-pattern request answered 200 or 500", "u42_logs"),
    Rule("NSW103", M, "exploit path answered, then only 404: lock-out, not proof of a patch", "u42_lock404"),
    Rule("NSW104", H, "NemesIIS-pattern request answered with an empty 200", "u42_hide"),
    Rule("NSW105", M, "pattern requests spread across one /24, one or two per address", "u42_spread"),
    Rule("NSW106", H, "published Unit 42 indicator in a web log", "u42_ioc"),
    Rule("NSW107", M, "payload-header name from the Unit 42 write-up logged", "u42_headers"),
    # File listings
    Rule("NSW200", H, "files with the .sorry extension", "u42_encrypt"),
    Rule("NSW201", M, ".tmpab or .tmpac temporary files", "u42_encrypt"),
    Rule("NSW202", H, "Sorry loader or MSBuild staging path", "u42_ioc"),
    Rule("NSW203", H, "iisexpress_worker.exe present", "u42_miner"),
    Rule("NSW204", H, "look-alike of default.aspx in WinSxS", "u42_rename"),
    Rule("NSW205", L, "web page in WinSxS written on or after the cutoff", "u42_rename"),
    Rule("NSW206", M, "preStartInitList.web changed on or after the cutoff", "u42_prestart"),
    Rule("NSW207", L, "DLL in Temporary ASP.NET Files created on or after the cutoff", "u42_prestart"),
    Rule("NSW208", M, "executable inside an ASP.NET compilation cache", "u42_miner"),
    Rule("NSW209", M, "README.md beside .sorry files", "u42_note"),
    # Copied file contents
    Rule("NSW300", H, "file matches the published ransom note hash", "u42_ioc"),
    Rule("NSW301", H, "file contains the published qTox ID", "u42_ioc"),
    Rule("NSW302", M, "qTox-style contact ID in a note", "u42_note"),
    Rule("NSW303", H, "Base64 text that decodes to a Windows executable", "u42_b64"),
    Rule("NSW304", M, "MSBuild project with an inline task", "u42_inline"),
    Rule("NSW305", INFO, "assemblies named in preStartInitList.web", "u42_prestart"),
    # Process and security events
    Rule("NSW400", H, "w3wp.exe started MSBuild.exe", "u42_msbuild"),
    Rule("NSW401", M, "w3wp.exe started a shell", "u42_endpoint"),
    Rule("NSW402", L, "w3wp.exe started a compiler", "u42_endpoint"),
    Rule("NSW403", M, "certutil download", "u42_certutil"),
    Rule("NSW404", M, "file rebuilt from echo|set /p= chunks", "u42_chunk"),
    Rule("NSW405", H, "potato privilege-escalation tool", "u42_potato"),
    Rule("NSW406", M, "ownership or ACL change on WinSxS", "u42_rename"),
    Rule("NSW407", M, "SQL Server or MySQL stopped from a command line", "u42_prep"),
    Rule("NSW408", M, "local account created or added to Administrators from a command line", "u42_admin"),
    Rule("NSW409", M, "RDP or WinRM switched on from a command line", "u42_admin"),
    Rule("NSW410", H, "iisexpress_worker.exe ran", "u42_miner"),
    Rule("NSW411", H, "DeviceHealth scheduled task from the Sorry indicator table", "u42_ioc"),
    Rule("NSW412", M, "in-memory assembly load from a command line", "u42_reflect"),
    Rule("NSW413", M, "local account created on or after the cutoff (4720)", "u42_admin"),
    Rule("NSW414", H, "member added to local Administrators on or after the cutoff (4732)", "u42_admin"),
    Rule("NSW415", H, "published Unit 42 indicator in an event", "u42_ioc"),
    # Local accounts
    Rule("NSW500", H, "account named nmsadm", "u42_admin"),
    Rule("NSW501", M, "enabled local administrator with a password set on or after the cutoff", "u42_admin"),
    Rule("NSW502", L, "enabled local account with a password set on or after the cutoff", "u42_admin"),
]

RULES: dict[str, Rule] = {r.rule_id: r for r in _TABLE}

# Web-log rules that cannot tell an exploited server from a probed one on their own. Unit 42 says a 500 does
# not mean the exploit failed, but nothing in the sources says a patched server never logs one. They rise
# to high only when a finding from another input backs them up.
CORROBORATED_RULES = frozenset({"NSW102", "NSW103"})
# Findings that do not count as backing: they have ordinary causes or come from the same web logs.
NOT_CORROBORATION = frozenset(
    {"NSW100", "NSW101", "NSW102", "NSW103", "NSW105", "NSW107", "NSW406", "NSW413", "NSW501", "NSW502"}
)


def corroborate(findings: list[Finding]) -> None:
    """Raise NSW102 and NSW103 to high when another finding backs them up. Changes the findings in place."""
    backing = sorted(
        {f.rule_id for f in findings if f.severity >= Severity.MEDIUM and f.rule_id not in NOT_CORROBORATION}
    )
    if not backing:
        return
    for f in findings:
        if f.rule_id in CORROBORATED_RULES and f.severity < Severity.HIGH:
            f.severity = Severity.HIGH
            f.detail += f" Raised to high because {', '.join(backing[:4])} also matched."


# Rules whose severity rises to high when the process descends from w3wp.exe.
ESCALATE_UNDER_W3WP = frozenset({"NSW403", "NSW404", "NSW406", "NSW407", "NSW408", "NSW409", "NSW412"})


def make(
    rule_id: str,
    where: str,
    detail: str,
    *,
    when: str = "",
    count: int = 1,
    evidence: list[str] | None = None,
    severity: Severity | None = None,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        severity=rule.severity if severity is None else severity,
        title=rule.title,
        where=where,
        detail=detail,
        basis=rule.basis,
        when=when,
        count=count,
        evidence=list(evidence or []),
    )
