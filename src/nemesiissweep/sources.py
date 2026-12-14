"""Primary sources and the exact sentences the rules rely on.

Quotes are copied as published. Inline code formatting on the source pages
is not part of the quoted text. ``docs/sources.md`` says when and how each
page was read.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    key: str
    title: str
    publisher: str
    date: str
    url: str


@dataclass(frozen=True)
class Quote:
    source: str
    text: str


SOURCES: dict[str, Source] = {
    "unit42": Source(
        "unit42",
        "NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS, ASP.NET Actively Exploited",
        "Palo Alto Networks Unit 42",
        "2026-12-11 (updated through 2026-12-13)",
        "https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/",
    ),
    "cisa": Source(
        "cisa",
        "Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching",
        "CISA",
        "2026-12-10 (last revised 2026-12-11)",
        "https://www.cisa.gov/news-events/alerts/2026/12/10/"
        "critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching",
    ),
    "ms_iislog": Source(
        "ms_iislog",
        "Log File <logFile> (system.applicationHost/sites/site)",
        "Microsoft Learn",
        "undated",
        "https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/site/logfile/",
    ),
    "ms_w3c": Source(
        "ms_w3c",
        "W3C Logging",
        "Microsoft Learn",
        "undated",
        "https://learn.microsoft.com/en-us/windows/win32/http/w3c-logging",
    ),
    "ms_inline": Source(
        "ms_inline",
        "MSBuild inline tasks",
        "Microsoft Learn",
        "undated",
        "https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-inline-tasks",
    ),
    "ms_sysmon": Source(
        "ms_sysmon",
        "Sysmon",
        "Microsoft Learn (Sysinternals)",
        "undated",
        "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon",
    ),
    "ms_4688": Source(
        "ms_4688",
        "4688(S): A new process has been created.",
        "Microsoft Learn",
        "undated",
        "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/"
        "threat-protection/auditing/event-4688",
    ),
    "ms_4720": Source(
        "ms_4720",
        "4720(S): A user account was created.",
        "Microsoft Learn",
        "undated",
        "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/"
        "threat-protection/auditing/event-4720",
    ),
    "ms_4732": Source(
        "ms_4732",
        "4732(S): A member was added to a security-enabled local group.",
        "Microsoft Learn",
        "undated",
        "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/"
        "threat-protection/auditing/event-4732",
    ),
    "ms_4698": Source(
        "ms_4698",
        "4698(S): A scheduled task was created.",
        "Microsoft Learn",
        "undated",
        "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/"
        "threat-protection/auditing/event-4698",
    ),
    "ms_fdeny": Source(
        "ms_fdeny",
        "fDenyTSConnections",
        "Microsoft Learn (Windows unattend reference)",
        "undated",
        "https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/"
        "microsoft-windows-terminalservices-localsessionmanager-fdenytsconnections",
    ),
}

Q: dict[str, Quote] = {
    "u42_logs": Quote(
        "unit42",
        "Because exploitation succeeds even when IIS logs an HTTP 500 error, threat hunters should audit web logs for overlong URIs containing multi-dot traversals (/.../), cookieless session tokens (/(X(...))/) and encoded Unicode delimiters targeting WinSxS paths.",
    ),
    "u42_overlong": Quote(
        "unit42",
        "An attacker first sends a URL exceeding 259 characters padded with multi-dot segments (/.../).",
    ),
    "u42_cookieless": Quote(
        "unit42",
        "Pairing a cookieless session token (/(X(...))/) with a ..? sequence then triggers a pointer mismatch in IIS's aspnet_filter.dll module.",
    ),
    "u42_unicode": Quote(
        "unit42",
        "That mismatch smuggles Unicode-encoded quotation marks and line separators directly into ASP.NET's dynamic runtime compiler.",
    ),
    "u42_endpoint": Quote(
        "unit42",
        "On endpoints, monitor w3wp.exe for unexpected vbc.exe compiler invocations, child shells or anomalous file writes indicating post-exploitation persistence.",
    ),
    "u42_checkonly": Quote(
        "unit42", "These confirmed execution by writing the machine name into the response."
    ),
    "u42_notprobe": Quote(
        "unit42",
        "The latter two attackers disabled the exploit path for everyone else without patching; therefore, a server that stops responding to NemesIIS probes is not necessarily patched.",
    ),
    "u42_lock404": Quote(
        "unit42",
        "Every later exploit attempt returned HTTP 404, including the Sorry operator's return about 4.5 hours later, yet the server remained unpatched and compromised.",
    ),
    "u42_hide": Quote(
        "unit42",
        "The DLL returns an empty HTTP 200 to NemesIIS-pattern requests that lack the attacker's secret header.",
    ),
    "u42_spread": Quote(
        "unit42",
        "On Dec. 13, 19 addresses in one /24 range block each sent one or two requests, each guessing a different .NET Framework build.",
    ),
    "u42_headers": Quote(
        "unit42",
        "The name of the header carrying the payload URL changes every run (X-ATOUXL, X-BEEWOS, X-XPRKPD, X-JBWHIR). Detections should not rely on it.",
    ),
    "u42_ioc": Quote(
        "unit42", "Table 1. Indicators associated with Sorry ransomware delivered through NemesIIS."
    ),
    "u42_msbuild": Quote(
        "unit42",
        "Defenders should treat w3wp.exe starting MSBuild.exe as a high-fidelity sign of compromise, because this parent-child pair has no legitimate use on an IIS or Exchange server.",
    ),
    "u42_inline": Quote(
        "unit42", "The loader starts MSBuild.exe with a project file containing an inline C# task."
    ),
    "u42_prep": Quote(
        "unit42",
        "Before encrypting, the ransomware deletes its scheduled task and stops SQL Server and MySQL services to unlock database files.",
    ),
    "u42_encrypt": Quote(
        "unit42",
        "The ransomware writes each encrypted file to a temporary file (.tmpab, or .tmpac for configuration files) and then renames it with the .sorry extension.",
    ),
    "u42_note": Quote("unit42", "It drops a ransom note named README.md that contains a qTox contact ID."),
    "u42_files_only": Quote(
        "unit42",
        "Because the whole chain runs in memory inside trusted binaries, detections based on files alone may miss it.",
    ),
    "u42_b64": Quote(
        "unit42",
        "Staged a Base64-encoded .NET loader in the web application cache, then ran it with Assembly.Load.",
    ),
    "u42_potato": Quote(
        "unit42",
        "Fetched an encrypted second stage over anonymous FTP and injected it into dllhost.exe using EfsPotato (after GodPotato failed).",
    ),
    "u42_admin": Quote(
        "unit42", "Created the hidden local administrator nmsadm and enabled RDP and a WinRM listener."
    ),
    "u42_rename": Quote(
        "unit42",
        "Used a self-deleting scheduled task to take ownership of the WinSxS folders the exploit depends on and rename default.aspx to defauIt.aspx (capital I).",
    ),
    "u42_miner": Quote(
        "unit42",
        "It ran as iisexpress_worker.exe from ASPNET_Cache and connected over TLS to private relays (ports such as 80, 443 and 3000), not to public pools.",
    ),
    "u42_prestart": Quote(
        "unit42",
        "A DLL in Temporary ASP.NET Files, listed in that folder's preStartInitList.web, loads on every application pool start.",
    ),
    "u42_chunk": Quote(
        "unit42",
        "The attackers attempted to rebuild the file on the server using chunks of Base64 text sent through the NemesIIS command channel with echo|set /p=.",
    ),
    "u42_certutil": Quote("unit42", "Downloads of second-stage payloads with PowerShell and certutil"),
    "u42_reflect": Quote(
        "unit42",
        "Each used Reflection.Assembly.Load or System.Reflection.Assembly.LoadFile to load and run attacker-supplied .NET assembly code contained within the exploit HTTP request, as shown below in Figure 5.",
    ),
    "u42_patch": Quote(
        "unit42",
        "Defenders should apply Microsoft's Dec. 8, 2026, .NET Framework security updates and reboot affected servers immediately, using edge WAF rules or disabling legacy path handling only as temporary cover against alternate URL encodings.",
    ),
    "u42_oob": Quote(
        "unit42",
        "On Dec. 10, 2026, in an out-of-band Internet Information Services (IIS) security update, Microsoft also disclosed CVE-2026-105519, an additional unauthenticated access restriction bypass vulnerability in IIS that can facilitate remote code execution.",
    ),
    "u42_seconds": Quote("unit42", "Encryption can begin within seconds of exploitation."),
    "u42_system": Quote(
        "unit42",
        "On Exchange servers, the application pools run as LocalSystem, so every stage runs as SYSTEM inside Microsoft-signed processes and no ransomware executable is written to disk.",
    ),
    "u42_rotate": Quote(
        "unit42",
        "Rotate ASP.NET machine keys, synchronizing keys across IIS applications with multiple servers",
    ),
    "cisa_rotate": Quote(
        "cisa",
        "After applying patches on internet-facing or potentially exposed IIS servers, rotate ASP.NET machine keys and then restart IIS (or the host) to apply the change.",
    ),
    "cisa_logs": Quote(
        "cisa",
        "Review WAF, reverse-proxy, and IIS logs (including HTTPERR logs) for anomalous HTTP requests containing encoded quotation marks, Unicode punctuation variants, or line separators in URL paths.",
    ),
    "ms_iislog_default": Quote(
        "ms_iislog",
        "The default values are Date, Time, ClientIP, UserName, ServerIP, Method, UriStem, UriQuery, TimeTaken, HttpStatus, Win32Status, ServerPort, UserAgent, HttpSubStatus, and Referer.",
    ),
    "ms_w3c_bytes": Quote("ms_w3c", "The number of bytes sent by the server."),
    "ms_inline_factory": Quote("ms_inline", "You create an inline task by using a code task factory."),
    "ms_sysmon_guid": Quote(
        "ms_sysmon",
        "The ProcessGUID field is a unique value for this process across a domain to make event correlation easier.",
    ),
    "ms_4688_what": Quote("ms_4688", "This event generates every time a new process starts."),
    "ms_4720_what": Quote("ms_4720", "This event generates every time a new user object is created."),
    "ms_4732_what": Quote(
        "ms_4732",
        "This event generates every time a new member was added to a security-enabled (security) local group.",
    ),
    "ms_4698_what": Quote("ms_4698", "This event generates every time a new scheduled task is created."),
    "ms_fdeny_what": Quote(
        "ms_fdeny", "fDenyTSConnections specifies whether Remote Desktop connections are enabled."
    ),
}


def cite(key: str) -> str:
    """The quote in typographic quotation marks, for reports."""
    return f"\u201c{Q[key].text}\u201d"


def url_of(key: str) -> str:
    return SOURCES[Q[key].source].url
