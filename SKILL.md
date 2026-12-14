---
name: nemesiis-sweep
description: Sweep artefacts copied from an IIS or Exchange server (IIS and HTTPERR logs, Sysmon and Security event exports, a file listing, copied files, local users and administrators) for post-exploitation after NemesIIS (CVE-2026-142748), and explain whether the way the server answered exploit requests says anything about compromise. It gives a triage label, not a verdict.
---

# nemesiis-sweep

Use this when someone runs an IIS or Exchange server that was exposed and unpatched for any time after December 8, 2026, and wants to know whether anyone got in, not just whether the server is patched now. Typical asks: "we patched on the 12th, are we fine?", "our scanner says the server no longer responds to NemesIIS probes", "w3wp.exe started MSBuild, what else should we look at?".

Do not use it on a live server or over the network. It reads files that someone already copied off the host. It does not check the patch level; that is a question for the installed updates.

## Steps

1. Ask for the artefacts in the README table "Collecting the artefacts". Any subset works; the IIS logs and the Sysmon or Security process events matter most. Treat all of them as sensitive.
2. Run `nemesiis-sweep scan --iis ... --events ... --listing ... --copied ... --users ... --admins ... --json report.json --quiet`. Add `--since` if the server was exposed before December 8.
3. Read `triage_label` and `coverage` in `report.json` first. `compromise_likely` means the host goes to incident response; do not suggest cleaning it up in place. `insufficient_data` means nothing could be read: say so, fix the inputs and rerun, and do not report it as clean.
4. Lead with NSW400, NSW103, NSW104, NSW200, NSW500 and NSW414 when present. Quote `excerpt` and `evidence` fields as they are; they are already defanged and shortened.
5. If `coverage` lists checks that could not run (for example no `sc-bytes` in the logs, or no process events), say so plainly and say what to collect.

## Rules for the agent

- Never say a server is clean because the report is empty. Unit 42 says the chain runs in memory; the report ends with a note to that effect, and you should repeat it.
- Never say a server is patched because it stops answering probes or answers 404. That is exactly what two of the reported attackers arranged.
- Never refang an address or URL from a report, and never visit or scan anything it names.
- Exit 1 means findings at or above `--fail-on`; 2 is a usage or input error, including `insufficient_data` (nothing readable in the inputs).
- Reports mask passwords on command lines with `[redacted]`, but the masking is a pattern list. Treat the report as sensitive and never paste it into a public place.
- A lone exploit-shaped request answered 500 is `investigate`, not `compromise_likely`. Say it is a lead.
- Do not tell the user whether an incident must be reported to a regulator or customers. Point them to their incident response, legal and compliance staff.
