# Example

`demo.py` writes a synthetic case to `case/` and scans it:

```sh
python examples/demo.py
```

The case is one Exchange server, `EXCH01.corp.example`, built to show each part of the Unit 42 updates:

- `u_ex261212.log`: exploit-shaped requests from one address answered 500 (which still means the code ran), then the same shape from other addresses answered 404 after a rename; a spread scan from addresses in one /24; one exploit-shaped request answered 200 with 164 bytes; ordinary OWA and ECP traffic.
- `events.jsonl`: Sysmon event 1 records for `w3wp.exe` starting `vbc.exe`, `cmd.exe` and `MSBuild.exe`; SQL Server stopped, the `nmsadm` account created and RDP switched on from that `cmd.exe`; `takeown` on WinSxS from an unrelated parent; and Security 4720 and 4732 records.
- `listing.csv`: a `.sorry` file and a `README.md` beside it, a `.tmpac` file, a `defauIt.aspx` in WinSxS, a changed `preStartInitList.web` and a new DLL in Temporary ASP.NET Files, the DeviceHealth staging path.
- `copied/`: the ransom note (with a made-up qTox-style ID, not the published one), an MSBuild project with an inline task, a Base64 text file that decodes to a few bytes behind an `MZ` header, and `preStartInitList.web`.
- `users.json` and `admins.json`: `Get-LocalUser` and `Get-LocalGroupMember` output in Windows PowerShell 5.1 format.

Addresses are from the RFC 5737 documentation ranges, host names end in `.example`, and no file contains working code. `report.txt` and `report.json` are the output; the scan exits 1 with the triage label `compromise_likely`.

The `net user nmsadm ... /add` command line in `events.jsonl` carries a made-up password, so the committed reports show how it is masked: they print `net user nmsadm [redacted] /add`.
