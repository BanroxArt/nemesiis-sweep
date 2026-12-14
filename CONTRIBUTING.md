# Contributing

Useful contributions:

- A log, event or listing format the parsers misread, described with a synthetic file that reproduces it. Do not attach artefacts from a real server.
- A post-exploitation step from a published NemesIIS report that the rules miss, with the link and the exact text. Add a test that uses it.
- False positives from ordinary IIS, Exchange or Windows servicing activity, with an anonymised sample and where it was found.

Code changes:

- `ruff check .`, `ruff format --check .`, `python scripts/check.py`, `mypy` and `pytest -q` must pass.
- No network access anywhere in the package or the tests.
- Synthetic data only: RFC 5737 and RFC 3849 addresses, `example` host names, no real payloads. The Base64 "executable" in the tests is a few bytes behind an `MZ` header.
- New rules cite one sentence from a source in `src/nemesiissweep/sources.py`, word for word, and get a row in the README tables.
- Indicators stay defanged in the source and must come from a report linked in `docs/sources.md`.
