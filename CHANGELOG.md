# Changelog

## 0.1.0 (2026-12-14)

- `scan`: IIS W3C logs (with `#Fields` changes mid-file) and HTTPERR logs; Sysmon event 1 and Security 4688, 4698, 4699, 4720 and 4732 as JSON, JSON lines, CSV or Winlogbeat; file listings from `Export-Csv`, `ConvertTo-Json` or a bare path list; copied files; `Get-LocalUser` and `Get-LocalGroupMember` JSON from Windows PowerShell 5.1 or PowerShell 7. UTF-8 and UTF-16 with or without BOM.
- Web log rules NSW100-NSW107, including answered exploit requests followed by 404s (lock-out) and empty 200s.
- Listing rules NSW200-NSW209, including look-alike `default.aspx` names in WinSxS.
- Content rules NSW300-NSW305: ransom note hash and qTox ID, Base64 Windows executables, MSBuild inline tasks, `preStartInitList.web` entries.
- Event rules NSW400-NSW415 with process lineage by `ProcessGuid`, or by PID and time with a guard against reused PIDs; severity raised when the process descends from `w3wp.exe`.
- Account rules NSW500-NSW502.
- `rules`, `indicators` (text, CSV, JSON) and `checklist` subcommands.
- Text and JSON reports with a triage label (`triage_label`, `triage_text`, `triage_note`) and a coverage block; excerpts defanged and length-capped. Exit codes 0, 1, 2.
- Passwords on command lines (`net user`, `net1 user`, `net use`, `-Password`-style options, `ConvertTo-SecureString` literals, `Password=` pairs, `curl -u`) are masked as `[redacted]` in text and JSON reports.
- NSW102 and NSW103 are medium on their own and rise to high only when another finding backs them up; a lone request answered 500 gives `investigate`.
- Empty or unreadable input gives the label `insufficient_data` and exit 2, and an input that gave nothing is listed under "not checked".
- NSW500 also matches `nmsadm$`.
- Reports describe Unit 42's two lock-out cases by cluster (rename: cluster 1; empty-200 DLL: cluster 3) and no longer print the brief's "latter two attackers" sentence.
