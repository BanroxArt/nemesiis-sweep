# Sources

Read on Monday, December 14, 2026, between about 9:05 and 9:20 AM PT, by plain HTTPS GET (HTTP 200), with the HTML saved and stripped to text. The sentences the rules and README rely on are in `src/nemesiissweep/sources.py` and were checked word for word against those copies (whitespace collapsed). `nemesiis-sweep rules` prints the sentence behind each rule.

A Huntress write-up on the same campaign returned HTTP 403 to a plain GET and was not used.

## The incident

- **NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS, ASP.NET Actively Exploited.** Palo Alto Networks Unit 42. The page shows "Published: December 11, 2026" and an update log running from December 10 to December 13, 2026; the copy read is the one with the December 13, 2:20 PT update.
  https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
  The request shape (overlong paths, multi-dot segments, cookieless tokens, Unicode quotes and separators, WinSxS targets) and the note that exploitation succeeds even when IIS logs a 500. Update log: the December 12 update (2:48 PM PT) added the Sorry ransomware section and the indicator table; the December 13 update (2:20 PM PT) added the attacks on Unit 42's unpatched honeypot Exchange server (the clusters). The December 12 and 13 additions this tool is built on: Sorry ransomware delivered through `w3wp.exe` and `MSBuild.exe` with an inline task, `.tmpab`/`.tmpac` temporary files, `.sorry` files and a `README.md` note with a qTox ID, SQL Server and MySQL stopped first; cluster 1 (hidden administrator `nmsadm`, RDP and WinRM switched on, a potato tool, `default.aspx` in WinSxS renamed to `defauIt.aspx`); cluster 3 (`iisexpress_worker.exe` from `ASPNET_Cache`, a DLL listed in `preStartInitList.web` answering exploit requests with an empty 200, running only in memory); the spread scan from one /24; chunked `echo|set /p=` delivery, certutil and reflective loading; the payload header names; the Indicators of Compromise table. All NSW1xx to NSW5xx rules except the Microsoft-only parts rest on this page.

  The brief contradicts itself in one place. Its summary sentence says "The latter two attackers disabled the exploit path for everyone else without patching", after a list that ends with a disguised cryptominer and a failed cryptominer deployment. Its cluster sections give the rename of `default.aspx` (and the 404s after it) to cluster 1, and the empty 200 to cluster 3, the disguised miner. The tool and the README follow the cluster sections, and quote only the conclusion, "a server that stops responding to NemesIIS probes is not necessarily patched."

  Indicators are copied from Table 1 as published and kept defanged in `src/nemesiissweep/indicators.py`; they are matched after refanging. Nothing in the package resolves or contacts them.

- **Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching.** CISA alert, December 10, 2026, last revised December 11, 2026.
  https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching
  KEV dates for CVE-2026-142748 (December 9) and CVE-2026-105519 (December 10); the advice to review IIS logs for the request pattern (NSW101) and to rotate machine keys after patching. The README's "Known" ransomware-use value is from the KEV catalog JSON, version 2026.12.11, downloaded the same morning. The catalog names no ransomware family and gives no date for that value.

## Windows and IIS formats

All Microsoft Learn pages below are undated reference pages.

- **Log File `<logFile>`.** https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/site/logfile/
  Default log directory and the default `logExtFileFlags` set, which does not include `BytesSent`. Basis for the NSW104 coverage note.
- **W3C Logging (HTTP Server API).** https://learn.microsoft.com/en-us/windows/win32/http/w3c-logging
  The `#Fields` directive and field names, including `sc-bytes`.
- **MSBuild inline tasks.** https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-inline-tasks
  `UsingTask` with `TaskFactory` and a `Task`/`Code` body (NSW304).
- **Sysmon.** https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
  Event ID 1 and `ProcessGuid`, used to build process lineage.
- **4688(S): A new process has been created.** https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
  `NewProcessId`, `ProcessId` (the creator) and `CommandLine`.
- **4720(S): A user account was created.** https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720
- **4732(S): A member was added to a security-enabled local group.** https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732
- **4698(S): A scheduled task was created.** https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698
- **fDenyTSConnections.** https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-terminalservices-localsessionmanager-fdenytsconnections
  The page lists `true` (connections denied, the default) and `false` (connections enabled). NSW409 treats a registry write of 0 as `false`; that mapping is ours.

## Related tools

- **offseq/nemesiis-check.** https://github.com/offseq/nemesiis-check
  Patch check, external scanner, IIS log hunter and SIEM queries for the same CVEs. Read to avoid repeating it; no code was taken from it.
- **machinekey-audit.** https://github.com/BanroxArt/machinekey-audit
  Checks that ASP.NET machine keys were rotated after patching.

## Our own choices

These are not from any source and are marked as such where they appear:

- NSW102 and NSW103 as medium findings that rise to high only with a finding from another source, and the list of findings that do not count as backing (`NOT_CORROBORATION` in `rules.py`);
- which command-line argument shapes are masked in reports (`redact.py`);
- the 300-byte "empty 200" ceiling (NSW104, `--empty-bytes`);
- three 404s in a row for a lock-out (NSW103, `--min-404`);
- eight addresses in one /24 for a spread scan (NSW105, `--spread`); Unit 42 reported 19;
- the default cutoff of December 8, 2026, the patch date;
- which pairs of characters count as look-alikes (NSW204).
