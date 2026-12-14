# nemesiis-sweep

Offline sweep of an IIS or Exchange server for what happened after NemesIIS (CVE-2026-142748) was used against it. It reads artefacts already copied off the host: IIS and HTTPERR logs, process and security events, a file listing, a few copied files and the local accounts. It looks for the post-exploitation activity Palo Alto Networks Unit 42 described in its December 12 and December 13, 2026 updates: the Sorry ransomware chain through MSBuild, the `nmsadm` account, a renamed `default.aspx` that made later exploit attempts fail with 404, a DLL in Temporary ASP.NET Files that answers exploit-shaped requests with an empty 200, and a miner run from `ASPNET_Cache`. It reports a triage label, not a verdict on the host. No live access to the host, no network, standard library only.

Built and maintained by Art Akopian, CEO of Banrox.

Engineering checklist, not legal advice. Tested on synthetic data only.

## Why

Microsoft patched CVE-2026-142748 on December 8, 2026. CISA added it to the Known Exploited Vulnerabilities catalog on December 9 and published an alert on December 10, revised December 11 to add CVE-2026-105519, a second IIS flaw. In KEV catalog version 2026.12.11 the CVE-2026-142748 entry has known ransomware campaign use set to "Known"; the catalog names no ransomware family and gives no date for that value. Unit 42 says that in the week before the patch, Cortex Xpanse "observed more than 1.2 million internet-exposed ASP.NET instances across about 869,000 IP addresses, running a .NET Framework version line affected by CVE-2026-142748", and that the flaw "could potentially expose internet-facing infrastructure such as Exchange, SharePoint and RD Web Access portals to takeover via a single crafted HTTP GET request."

The Unit 42 brief was updated seven times between December 10 and 13. The December 12 update (2:48 PM PT) added the Sorry ransomware section. The December 13 update (2:20 PM PT) added what several attackers did on Unit 42's unpatched honeypot Exchange server. Three points matter for anyone deciding whether a server they patched late is clean.

1. No ransomware executable is written to disk. One request runs injected code in `w3wp.exe`, which loads a .NET assembly in memory and starts `MSBuild.exe` with an inline C# task that loads the encryptor. Unit 42:

   > "Defenders should treat w3wp.exe starting MSBuild.exe as a high-fidelity sign of compromise, because this parent-child pair has no legitimate use on an IIS or Exchange server."

2. A server can stop answering the exploit without being patched. Unit 42 describes two such cases on the honeypot, and its conclusion is "a server that stops responding to NemesIIS probes is not necessarily patched."

   - Cluster 1 (December 12): the attacker created the local administrator `nmsadm` and used a scheduled task to take ownership of the WinSxS folders the exploit depends on and rename `default.aspx` to `defauIt.aspx` (capital I). Unit 42: "Every later exploit attempt returned HTTP 404, including the Sorry operator's return about 4.5 hours later, yet the server remained unpatched and compromised."
   - Cluster 3 (December 13): a miner ran as `iisexpress_worker.exe` from `ASPNET_Cache`, and its persistence is a DLL in Temporary ASP.NET Files, listed in `preStartInitList.web`. Unit 42: "The DLL returns an empty HTTP 200 to NemesIIS-pattern requests that lack the attacker's secret header." Requests that carry the header get through.

   Unit 42's summary sentence credits this to "the latter two attackers", after a list that ends with a disguised miner and a failed miner delivery. Its cluster sections give the rename to cluster 1 and the empty 200 to cluster 3. This README and the tool follow the cluster sections.

3. Scanning was spread out to stay under per-address thresholds: "On Dec. 13, 19 addresses in one /24 range block each sent one or two requests, each guessing a different .NET Framework build."

Other tools cover the first half of the response. [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) checks the patch level, scans for exposure, hunts the request shape in IIS and HTTPERR logs and ships SIEM queries. [machinekey-audit](https://github.com/BanroxArt/machinekey-audit) checks that ASP.NET machine keys were actually rotated after patching, as CISA asks. This tool covers the second half: given the server's logs, events and files, did any of the reported post-exploitation happen, and does the way the server answered the exploit say anything about whether someone else got there first.

Unit 42 names Exchange, SharePoint and RD Web Access portals as the infrastructure at risk; it does not mention banks. We wrote the tool for teams that run on-premises Exchange or ASP.NET Framework servers, which can include banks and fintechs. A late patch on one of those servers is an incident question, not only a patching question.

## Install and run

```sh
pip install .            # Python 3.11+, standard library only at runtime

nemesiis-sweep scan \
    --iis case/W3SVC1/u_ex261212.log --iis case/HTTPERR/httperr1.log \
    --events case/sysmon.json --events case/security.json \
    --listing case/listing.csv \
    --copied case/copied \
    --users case/users.json --admins case/admins.json \
    --json case/report.json --text case/report.txt

nemesiis-sweep checklist       # what to do, in order, each step with its source
nemesiis-sweep rules           # every rule and the sentence it rests on
nemesiis-sweep indicators      # Unit 42's published indicators, defanged
```

Every input option can be repeated, and any subset works. An input that is given but yields nothing readable is listed under "not checked" in the report, and if nothing at all can be read the scan stops with exit code 2 (see "Reading the result"). `--since` (default `2026-12-08T00:00:00Z`) is the cutoff for rules that depend on when something changed. Widen it if the server was exposed to other bugs earlier.

### Collecting the artefacts

Run on the server or against a mounted image, as an administrator. The commands below were written from Microsoft's documentation. They have not been tested against real Windows output, so check one saved sample before relying on them. Treat everything collected as sensitive: command lines and listings carry user names, and logs carry client addresses.

| Input | How to get it | Notes |
|---|---|---|
| `--iis` | Copy `%SystemDrive%\inetpub\logs\LogFiles\W3SVC*\*.log` and `%SystemRoot%\System32\LogFiles\HTTPERR\*.log` | W3C extended format. `sc-bytes` (BytesSent) is not in IIS's default field set; without it the empty-200 check cannot run, and the report says so. |
| `--events` | `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime='2026-12-08'} \| ForEach-Object { $x = [xml]$_.ToXml(); $h = [ordered]@{EventID = $_.Id; Computer = $_.MachineName}; foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }; [pscustomobject]$h } \| ConvertTo-Json -Depth 3 \| Out-File sysmon.json -Encoding utf8` | Same pipeline with `LogName='Security'; Id=4688,4698,4699,4720,4732` for the Security log, plus `TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')` in the hashtable. 4688 has command lines only if that policy was on before the incident. JSON lines, CSV and Winlogbeat's `winlog.event_data` layout are read too. |
| `--listing` | `Get-ChildItem -Path 'C:\Windows\WinSxS','C:\ProgramData','C:\Windows\Temp','C:\Windows\SystemTemp','C:\Windows\Microsoft.NET','C:\inetpub','C:\Program Files\Microsoft\Exchange Server' -Recurse -Force -File -ErrorAction SilentlyContinue \| Select-Object FullName, Length, @{n='CreationTimeUtc';e={$_.CreationTimeUtc.ToString('o')}}, @{n='LastWriteTimeUtc';e={$_.LastWriteTimeUtc.ToString('o')}} \| Export-Csv listing.csv -NoTypeInformation -Encoding UTF8` | The `ToString('o')` columns avoid culture-dependent dates; plain `Export-Csv` dates in US format are read too. A bare path list (`dir /s /b`) works, but the time-based rules are skipped. Unit 42 does not give the full path of the `ASPNET_Cache` folder the miner ran from, so keep the Exchange and IIS trees in. |
| `--copied` | Copy, keeping the path below `C:\`: any `README.md` next to `.sorry` files, `C:\ProgramData\DeviceHealth_*`, `C:\Windows\Temp\H_*`, `C:\Windows\SystemTemp\nemesis_url`, and `preStartInitList.web` plus small `.txt` files from Temporary ASP.NET Files | Read for content only. Links are not followed; at most 200,000 files and 1 MiB per file are read. |
| `--users` | `Get-LocalUser \| Select-Object Name, Enabled, SID, PasswordLastSet, LastLogon \| ConvertTo-Json \| Out-File users.json` | Windows PowerShell 5.1 and PowerShell 7 date formats are both read. |
| `--admins` | `Get-LocalGroupMember -SID S-1-5-32-544 \| Select-Object Name, SID, PrincipalSource, ObjectClass \| ConvertTo-Json \| Out-File admins.json` | S-1-5-32-544 is the built-in Administrators group, whatever its local name. |

## What `scan` reports

Severity is what the finding means if it is true, not how sure the match is. Every rule rests on one quoted sentence; `nemesiis-sweep rules` prints them and [docs/sources.md](docs/sources.md) says where each comes from.

### Web logs

| Rule | Severity | Finding | Basis |
|---|---|---|---|
| NSW100 | medium | Requests with the NemesIIS shape: multi-dot segments (`/.../`), a cookieless token (`/(X(...))/`), WinSxS in the path, `..?`, Unicode quotes or line separators (raw, `%E2%80%..` or `%u20..`), a path over 259 characters, VB.NET fragments. Strong combinations only; summarised per server with the busiest client addresses. | Unit 42 hunting guidance, CISA log guidance |
| NSW101 | low | A single weak trait, for example a cookieless token on its own, which ordinary ASP.NET sites also use | CISA |
| NSW102 | medium, high when corroborated | A pattern request answered 200 or 500. Unit 42: "exploitation succeeds even when IIS logs an HTTP 500 error", and check-only scanners confirm execution with a 200. The sources do not say whether a patched or filtered server also answers 500 to this shape, so a lone line is a lead | Unit 42 |
| NSW103 | medium, high when corroborated | Pattern requests that were answered (200 or 500), followed by three or more in a row that got 404 (`--min-404`). That is the cluster 1 lock-out. The sources do not say what a patched server returns for this shape, so the sequence alone is not proof of either | Unit 42 |
| NSW104 | high | A pattern request answered 200 with at most 300 bytes sent (`--empty-bytes`), which is what the cluster 3 persistence DLL does for requests without its secret header. Needs `sc-bytes`. The 300-byte default is our guess at headers-only, not a figure from the report | Unit 42 |

NSW102 and NSW103 rise to high only when a finding from another source backs them up: any medium or high finding other than the web-log rules above and the ones with ordinary causes (NSW406, NSW413, NSW501, NSW502). The finding then says which rules backed it. Alone, they give the `investigate` label.
| NSW105 | medium | Eight or more addresses (`--spread`) in one /24 (or IPv6 /64), each sending one or two pattern requests on the same day | Unit 42 |
| NSW106 | high | A published Unit 42 address or URL anywhere in a request | Unit 42 Table 1 |
| NSW107 | medium | A logged custom header named like the ones Unit 42 published (`X-ATOUXL` and three more). Unit 42 says the name changes every run, so its absence means nothing | Unit 42 |

### File listing

| Rule | Severity | Finding | Basis |
|---|---|---|---|
| NSW200 | high | Files ending `.sorry`, grouped by folder | Unit 42 |
| NSW201 | medium | `.tmpab` / `.tmpac` temporary files | Unit 42 |
| NSW202 | high | `C:\ProgramData\DeviceHealth_<10 hex>\project.xml`, `C:\Windows\SystemTemp\nemesis_url\main_<PID>.txt`, `C:\Windows\Temp\H_<6 hex>\*.txt` | Unit 42 Table 1 |
| NSW203 | high | `iisexpress_worker.exe` anywhere | Unit 42 |
| NSW204 | high | A file in WinSxS whose name reads as `default.aspx` but is not: capital I for l, digit 1 or 0, Cyrillic or full-width letters. The evidence line lists the odd code points | Unit 42 |
| NSW205 | low | Web pages in WinSxS written on or after the cutoff. Servicing writes here, so the December updates will show up too | Unit 42 |
| NSW206 | medium | `preStartInitList.web` in Temporary ASP.NET Files changed on or after the cutoff | Unit 42 |
| NSW207 | low | DLLs in Temporary ASP.NET Files created on or after the cutoff. Recompiles after the patch reboot create these too | Unit 42 |
| NSW208 | medium | An `.exe` inside Temporary ASP.NET Files or `ASPNET_Cache` | Unit 42 |
| NSW209 | medium | `README.md` in a folder that also holds `.sorry` files | Unit 42 |

### Copied files

| Rule | Severity | Finding | Basis |
|---|---|---|---|
| NSW300 | high | SHA-256 equal to the ransom note in Unit 42's table | Unit 42 Table 1 |
| NSW301 | high | Contains the qTox ID from Unit 42's table | Unit 42 Table 1 |
| NSW302 | medium | Mentions qTox and carries a 76-hex-digit ID | Unit 42 |
| NSW303 | high / medium | Text that is Base64 of a Windows executable (starts `TVq`, decodes to `MZ`). High inside Temporary ASP.NET Files, `ASPNET_Cache` or a Sorry staging path; medium elsewhere | Unit 42 |
| NSW304 | high / medium | MSBuild project with an inline task (`UsingTask` with a `TaskFactory` and a `Code` element). High at the Sorry staging path | Unit 42, Microsoft Learn |
| NSW305 | info | The assembly names a `preStartInitList.web` lists, for comparison with the application's `bin`. The file format is not documented; this is a text scrape | Unit 42 |

### Process and security events

The tool flags selected child processes of `w3wp.exe` (MSBuild, shells, compilers and the command lines below). It does not list every process under `w3wp.exe`, and a child with no rule here is not shown.

Where a rule says "high under w3wp", the severity rises to high when the process descends from `w3wp.exe`. Parents are resolved by Sysmon `ProcessGuid` when it is there, and otherwise by process ID and time on the same host. When the logged parent image and the resolved parent disagree (a reused process ID), the walk stops instead of guessing.

| Rule | Severity | Finding | Basis |
|---|---|---|---|
| NSW400 | high | `w3wp.exe` started `MSBuild.exe`, directly or through a shell | Unit 42 |
| NSW401 | medium | `cmd.exe`, `powershell.exe` or `pwsh.exe` with parent `w3wp.exe` | Unit 42 |
| NSW402 | low | `vbc.exe` or `csc.exe` with parent `w3wp.exe`. ASP.NET compiles pages this way, so this is context for the findings around it | Unit 42 |
| NSW403 | medium, high under w3wp | `certutil` with `-urlcache` or a URL | Unit 42 |
| NSW404 | medium, high under w3wp | `set /p=` appending to a file, the chunked Base64 rebuild | Unit 42 |
| NSW405 | high | GodPotato, EfsPotato or another `*potato*.exe` | Unit 42 |
| NSW406 | medium, high under w3wp | `takeown` or `icacls` on WinSxS | Unit 42 |
| NSW407 | medium, high under w3wp | SQL Server or MySQL stopped with `net stop`, `sc stop`, `Stop-Service` or `taskkill` | Unit 42 |
| NSW408 | medium, high under w3wp | `net user ... /add` (the password is masked in the report), `net localgroup administrators ... /add`, `New-LocalUser`, `Add-LocalGroupMember` | Unit 42 |
| NSW409 | medium, high under w3wp | `fDenyTSConnections` set to 0, `winrm quickconfig`, `Enable-PSRemoting`, a WinRM listener created | Unit 42, Microsoft Learn |
| NSW410 | high | `iisexpress_worker.exe` ran | Unit 42 |
| NSW411 | high | A task under `\Microsoft\Windows\DeviceHealth\D<ID>` in a command line or in 4698/4699 | Unit 42 Table 1 |
| NSW412 | medium, high under w3wp | `[Reflection.Assembly]::Load` and similar in a command line | Unit 42 |
| NSW413 | medium | 4720, account created on or after the cutoff | Unit 42, Microsoft Learn |
| NSW414 | high | 4732, member added to Administrators (S-1-5-32-544) on or after the cutoff | Unit 42, Microsoft Learn |
| NSW415 | high | A published Unit 42 indicator (address, module name, header name, `nmsadm`) in an event | Unit 42 Table 1 |

### Local accounts

| Rule | Severity | Finding | Basis |
|---|---|---|---|
| NSW500 | high | An account named `nmsadm`, with or without a trailing `$`. Unit 42 calls it hidden; this tool matches the name and does not test whether an account is hidden | Unit 42 |
| NSW501 | medium | An enabled member of Administrators whose password was set on or after the cutoff. This is a recency test, not a check for hiding | Unit 42 |
| NSW502 | low | Any other enabled local account whose password was set on or after the cutoff | Unit 42 |

## Reading the result

The report starts with one triage label (`triage_label` in the JSON, with `triage_text` and `triage_note`). It ranks what to look at first, from the rules above. It is not a determination about the host.

- `compromise_likely`: at least one high finding. Handle the host as compromised until incident response rules it out.
- `investigate`: medium findings only. Each needs an explanation. A lone exploit-shaped request answered 500 lands here.
- `leads_only`: low or informational findings only.
- `nothing_found`: something was read and nothing matched. That does not clear the host. Unit 42 says the chain runs in memory and "detections based on files alone may miss it", and this tool only sees what was collected.
- `insufficient_data`: nothing readable in the inputs, for example an empty log, a log whose lines do not match its `#Fields` header, or an event file with no recognisable fields. This says nothing about the host. The scan prints a message on stderr and exits 2.

Every report ends with a coverage block (what was read, which checks could not run and why) and the same note: whether a server is patched is answered by its installed updates, not by whether it still answers a probe.

Exit codes: 0 nothing at or above `--fail-on` (default `high`); 1 findings at or above it; 2 usage or input error, including `insufficient_data`. `--fail-on never` exits 0 on success, but not for `insufficient_data`.

Text and JSON reports. Addresses and URLs in reports are defanged (`192.0.2[.]1`, `hxxp://`), long multi-dot runs are shortened (`/...[x70]/`), Unicode quotes and separators are shown as escapes, and excerpts are capped at 240 characters.

Passwords on command lines are masked as `[redacted]` in both formats: the password argument of `net user`, `net1 user` and `net use` (including `/add` and `/domain` forms; `*`, which means "prompt", is left as it is), `-Password`, `--password`, `/password:`, `-pw`, `/rp` and similar options, `ConvertTo-SecureString` literals, `Password=` pairs, `curl -u user:password`, and `-p` or `/p:` for tools that take a password there (mysql, psexec, certutil and a few more). This is a pattern list. A secret in a shape it does not know will still print, and so can other sensitive text in command lines, paths and logs, so treat reports as sensitive.

## Example

`python examples/demo.py` writes a synthetic case to `examples/case/` (RFC 5737 addresses, example host names, no payloads) and scans it. The committed [report.txt](examples/report.txt) and [report.json](examples/report.json) are its output. See [examples/README.md](examples/README.md).

## Limits

- It only sees what was collected. No memory analysis: cluster 3 ran "only in w3wp.exe memory, which we recovered from a memory dump", and nothing here reads a dump.
- Network indicators and file names come from one vendor's honeypot and age fast. A miss means nothing.
- The empty-200 and lock-out checks read the server's own logs. If the attacker's DLL also suppresses logging, or the logs were rotated away, they show nothing.
- PID-based lineage can be wrong when IDs are reused quickly. Collect Sysmon with `ProcessGuid` where you can.
- NSW500 matches the name `nmsadm` (with or without a trailing `$`). Another account made to look hidden, such as one with a different name ending in `$`, is not detected as hidden.
- It does not patch, scan, rotate keys, contact anything or decide whether an incident must be reported. Ask your incident response, legal and compliance staff.

## Development

```sh
pip install -e '.[dev]'
ruff check . && ruff format --check . && python scripts/check.py && mypy && pytest -q
```

## Sources

[docs/sources.md](docs/sources.md) lists every page used, when it was read, and which rules rest on it.

## Licence

MIT. Copyright (c) 2026 Banrox Inc.
