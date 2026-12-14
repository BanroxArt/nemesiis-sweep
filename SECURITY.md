# Security

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this repository (Security tab). Please do not open a public issue for it.

In scope: the nemesiissweep package, its CLI and the examples.

Things worth a private report:

- A crafted log, event export, listing or copied file that makes the tool hang, use unbounded memory, follow a link, write anywhere other than the requested report paths, or open a network connection.
- A report excerpt that carries a live (not defanged) address or URL.
- A way to make the report say `nothing_found` or `insufficient_data` for input that contains one of the documented high-severity patterns.
- A password or other secret typed on a command line that reaches a text or JSON report unmasked. Include a synthetic command line, not one from a real server. The masking is a pattern list in `src/nemesiissweep/redact.py`, so new argument shapes are expected reports.
